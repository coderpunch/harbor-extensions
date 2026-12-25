"""Verify a scheduled model import from CLI approval through authenticated OCI pull."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import socket
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from model_fixture import (COMMIT, DEST, EXCLUDE, INCLUDE, MODEL, REPO, SELECTED, certificates, entry,  # noqa: E402
                           isolated_services, preview, run)
from fixture import digest, registry, request, token  # noqa: E402


def prepare(work, origin, admin, ca, profiles, credential, approved):
    def create(resource, data):
        run.session.cookies.clear()
        return run.call(run.session, "POST", origin + "/api/v2.0/" + resource, 201,
                        auth=("admin", admin), headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"},
                        json=data)

    create("projects", {"project_name": "private", "metadata": {"public": "false"}})
    robot = create("robots", {
        "name": "models", "duration": 1, "level": "project",
        "permissions": [{"kind": "project", "namespace": "private",
                         "access": [{"resource": "repository", "action": a} for a in ("pull", "push")]}],
    }).json()
    auth = run.local_file(work / "robot.json", json.dumps({"username": robot["name"], "password": robot["secret"]}))
    config = dict(model=MODEL, revision=COMMIT, destination=DEST, allow_licenses=["mit"],
                  include=INCLUDE, exclude=EXCLUDE, approved_manifest=approved,
                  robot_file=str(auth), hf_token_file=str(credential), registry_ca_file=str(ca))
    run.local_file(profiles, json.dumps({"profiles": [dict(name="tiny", kind="model-sync", config=config)]}))


def verify(origin, admin, expected):
    run.session.cookies.clear()
    path = REPO + "/manifests/" + COMMIT
    request(origin, token(origin, None, REPO), "GET", path, 401)
    grant = token(origin, ("admin", admin), REPO)
    raw = request(origin, grant, "GET", path).content
    run.check(digest(raw) == expected, "worker and CLI generated different manifest digests")
    document = json.loads(raw)
    files = document["layers"]
    run.check([item["annotations"]["org.cncf.model.filepath"] for item in files] == sorted(SELECTED),
              "published file list differs from approved paths")
    for desc in [document["config"], *files]:
        content = request(origin, grant, "GET", REPO + "/blobs/" + desc["digest"]).content
        run.check(len(content) == desc["size"] and digest(content) == desc["digest"], "unverified ModelPack blob")
        if "annotations" in desc:
            run.check(content == SELECTED[desc["annotations"]["org.cncf.model.filepath"]], "model contents differ")


def exercise(origin, admin, service, secret, approved, expected, calls, catalog):
    def view(body=None):
        run.session.cookies.clear()
        data = run.call(run.session, "POST" if body else "GET", origin + "/api/cp/v1/features",
                        auth=("admin", admin), json=body,
                        headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"}).json()
        [profile] = data["profiles"]
        run.check(profile["preview"] == dict(source=MODEL, revision=COMMIT,
                                            destination=DEST + ":" + COMMIT, manifest=approved),
                  "Core preview does not match CLI approval")
        return data["revision"], profile

    def change(action, **params):
        revision, profile = view()
        if action in ("schedule", "run"):
            params["profileFingerprint"] = profile["profileFingerprint"]
        updated, result = view(dict(action=action, revision=revision, profile="tiny", **params))
        run.check(updated != revision, "model schedule revision unchanged")
        return result

    def stats(path):
        return run.call(run.session, "GET", service + "/api/v1/jobs/" + path,
                        headers={"Authorization": "Harbor-Secret " + secret}).json()

    run.check(calls == {"metadata": 1}, "unexpected model downloads during CLI preview")
    scheduled = change("schedule", schedule="0 * * * * *")
    policy = scheduled["schedule_id"]
    run.check(policy and not scheduled.get("job_id"), "expected a periodic model policy")
    print("PASS CLI manifest agreed with Core and scheduled without a manual run")
    # Jobservice enqueues the first occurrences immediately. Follow its actual
    # execution ID so a minute boundary during submission cannot skew the test.
    deadline = time.monotonic() + 100
    while True:
        executions = [row["job"] for row in (stats(policy + "/executions") or [])]
        run.check(all(j["name"] == "CP_TRANSFER" and j["id"].startswith(policy + "@") and
                      j["status"] != "Error" for j in executions), "scheduled model import failed")
        if any(j["status"] == "Success" for j in executions):
            break
        run.check(time.monotonic() < deadline, "scheduled model import timed out")
        time.sleep(1)
    run.check(not change("stop")["schedule_id"], "scheduled model import not stopped")
    run.check(calls["registry"] and calls["metadata"] == 2 and
              all(calls[name] == 1 for name in SELECTED) and set(calls) == {*SELECTED, "registry", "metadata"},
              "incorrect Hub file requests or repeated publication")
    verify(origin, admin, expected)
    print("PASS periodic Jobservice ModelPack import, nested paths, exclusions, CLI digest and private pull")

    # The same commit now advertises a new selected file. Metadata is the
    # only allowed request, even when the commit tag already exists.
    catalog["siblings"].append(entry("assets/added.json", b"{}"))
    before = calls.copy()
    job = change("run")["job_id"]
    deadline = time.monotonic() + 25
    while True:
        status = stats(job)["job"]["status"]
        if status == "Error":
            break
        run.check(status != "Success" and time.monotonic() < deadline, "changed selection was not rejected")
        time.sleep(0.25)
    run.check(calls == before + Counter(metadata=1), "changed approval reached registry or file download")
    verify(origin, admin, expected)
    print("PASS changed model selection stopped before any downloads or registry contact")


def main():
    args = run.arguments("jobservice")
    run.check([name for _, name in socket.if_nameindex()] == ["lo"], "Isolated loopback namespace required")
    print("Testing Jobservice sha256", hashlib.sha256(args.jobservice.read_bytes()).hexdigest())
    with run.fixture() as (work, env, ca, key):
        certificates(ca, key)
        port = run.port()
        service = f"https://{run.IP}:{port}"
        profiles = run.local_file(work / "transfers.json", '{"profiles":[]}')
        core = {}
        with registry(work, args, env, ca, key, core_started=core.update,
                      HARBOR_FEATURE_MANAGEMENT="true", JOBSERVICE_URL=service,
                      HARBOR_TRANSFER_CONFIG=str(profiles)) as (origin, admin, _):
            value = run.random_value()
            credential = run.local_file(work / "hub-token", value)
            with isolated_services(ca, key, origin, value) as (proxy, calls, catalog):
                worker = dict(env, HTTPS_PROXY=proxy, SSL_CERT_FILE=str(ca))
                approved, expected = preview(work, worker, credential)
                prepare(work, origin, admin, ca, profiles, credential, approved)
                redis = core["_REDIS_URL_CORE"].rsplit("/", 1)[0] + "/2"
                loggers = [{"name": "STD_OUTPUT", "level": "ERROR"}]
                config = run.local_file(work / "jobs.yml", json.dumps({
                    "protocol": "https", "https_config": {"cert": str(ca), "key": str(key)}, "port": port,
                    "worker_pool": {"workers": 2, "backend": "redis",
                                    "redis_pool": {"redis_url": redis, "namespace": "model_test"}},
                    "job_loggers": loggers, "loggers": loggers,
                }))
                for name in ("CORE_URL", "JOBSERVICE_SECRET", "CORE_SECRET", "HARBOR_TRANSFER_CONFIG",
                             "PGSSLROOTCERT", "KEY_PATH"):
                    worker[name] = core[name]
                with run.process("jobservice", work, worker, args.jobservice, "-c", config) as proc:
                    run.ready(proc, service + "/api/v1/stats", str(ca), "Jobservice")
                    exercise(origin, admin, service, core["CORE_SECRET"], approved, expected, calls, catalog)


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        sys.exit(f"Model import failed. {exc}")
    except Exception as exc:
        sys.exit(f"Model import failed ({type(exc).__name__}). Check local prerequisites.")
