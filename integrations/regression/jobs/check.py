"""Run the packaged Harbor transfer worker in a disposable loopback-only Linux namespace."""
import hashlib
import json
from pathlib import Path
import socket
import sys
import tarfile
import time
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "registry")]
from fixture import digest, push, registry, request, run, token  # noqa: E402
from sftp_fixture import sftp  # noqa: E402

FEATURES = "/api/cp/v1/features"


def prepare(work, origin, admin, ca, ssh, profiles):
    def create(path, body):
        return run.call(run.session, "POST", origin + "/api/v2.0/" + path, 201,
                        auth=("admin", admin), headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"},
                        json=body)

    create("projects", {"project_name": "private", "metadata": {"public": "false"}})
    robot = create("robots", {
        "name": "archive", "duration": 1, "level": "project",
        "permissions": [{"kind": "project", "namespace": "private",
                         "access": [{"resource": "repository", "action": a} for a in ("pull", "push")]}],
    }).json()
    auth = run.local_file(work / "robot.json", json.dumps({"username": robot["name"], "password": robot["secret"]}))
    manifest = push(origin, admin)
    settings = dict(ssh, tag="latest", robot_file=str(auth), registry_ca_file=str(ca))
    prefix = urlsplit(origin).netloc + "/private/"
    backup = dict(settings, direction="export", repository=prefix + "app")
    restore = dict(settings, direction="import", repository=prefix + "restored", digest=digest(manifest))
    # The preview must be available without a Hub request or readable worker secrets.
    model = dict(model="demo/tiny", revision="e" * 40, destination=prefix + "tiny",
                 allow_licenses=["mit"], include=["*.safetensors"],
                 robot_file=str(work / "missing"), hf_token_file=str(work / "token"))
    run.local_file(profiles, json.dumps({"profiles": [
        {"name": "backup", "kind": "sftp", "config": backup},
        {"name": "restore", "kind": "sftp", "config": restore},
        {"name": "tiny", "kind": "model-sync", "config": model},
    ]}))
    return manifest


def exercise(work, origin, admin, service, secret, manifest):
    def api(body=None, expected=200):
        res = run.call(run.session, "POST" if body else "GET", origin + FEATURES, expected,
                       auth=("admin", admin), headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"}, json=body)
        run.check(all(k not in res.text for k in ("robot_file", "sftp_key_file", "sftp_host_key",
                                                  "sftp_address", "sftp_user", "hf_token_file",
                                                  '"fingerprint"', str(work))),
                  "Transfer settings exposed private profile details")
        if expected == 200:
            return res.json()

    def change(action, profile, **params):
        view = api()
        old = view["revision"]
        if action in ("run", "schedule"):
            params["profileFingerprint"] = next(p["profileFingerprint"] for p in view["profiles"]
                                                if p["name"] == profile)
        data = api(dict(revision=old, profile=profile, action=action, **params))
        run.check(data["revision"] != old, "Missing settings revision change")
        return next(p for p in data["profiles"] if p["name"] == profile)

    def wait(job_id, status):
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            response = run.call(run.session, "GET", service + "/api/v1/jobs/" + job_id,
                                headers={"Authorization": "Harbor-Secret " + secret})
            job = response.json()["job"]
            run.check(job["name"] == "CP_TRANSFER" and job["id"] == job_id, "Unexpected Jobservice task")
            if job["status"] == status:
                return
            run.check(job["status"] != "Error", "Transfer job failed")
            time.sleep(0.2)
        raise RuntimeError("Timed out waiting for transfer " + status)

    run.session.cookies.clear()
    run.call(run.session, "GET", origin + FEATURES, 403)
    view = api()
    stale = view["revision"]
    backup, restore, model = view["profiles"]
    prefix = urlsplit(origin).netloc + "/private/"
    run.check(backup["preview"] == {"source": prefix + "app:latest", "destination": "SFTP archive"} and
              restore["preview"] == {"source": "SFTP archive", "revision": digest(manifest),
                                     "destination": prefix + "restored:latest"} and
              model["preview"] == {"source": "demo/tiny", "revision": "e" * 40,
                                   "destination": prefix + "tiny:" + "e" * 40}, "Incorrect transfer preview")
    reviewed = dict(revision=stale, profile="backup", profileFingerprint=backup["profileFingerprint"])
    api(dict(reviewed, action="schedule", schedule="bad"), 400)
    api(dict(revision=stale, profile="backup", action="run"), 400)
    # A credential mount path can change independently of the database revision.
    profiles = work / "transfers.json"
    original = profiles.read_text(encoding="utf-8")
    replacement = json.loads(original)
    replacement["profiles"][0]["config"]["robot_file"] = str(work / "rotated.json")
    run.local_file(profiles, json.dumps(replacement))
    api(dict(reviewed, action="schedule", schedule="0 0 0 1 1 *"), 409)
    api(dict(reviewed, action="run"), 409)
    changed = api()
    run.check(changed["revision"] == stale and changed["profiles"][0]["preview"] == backup["preview"] and
              changed["profiles"][0]["profileFingerprint"] != backup["profileFingerprint"],
              "Expected unchanged settings and a new mounted transfer fingerprint")
    run.local_file(profiles, original)
    print("PASS redacted transfer preview and stale manual and periodic approvals rejected")
    scheduled = change("schedule", "backup", schedule="0 0 0 1 1 *")
    wait(scheduled["schedule_id"], "Scheduled")
    run.check(not api()["profiles"][0].get("schedule_profile_changed"), "Unexpected schedule drift")
    api(dict(reviewed, action="run"), 409)
    wait(change("run", "backup")["job_id"], "Success")
    run.local_file(profiles, json.dumps(replacement))
    drifted = api()["profiles"][0]
    run.check(drifted.get("schedule_profile_changed") and drifted.get("manual_profile_changed"),
              "Existing jobs should identify profile changes")
    stopped = change("stop", "backup")
    run.local_file(profiles, original)
    run.check(not stopped["schedule_id"] and stopped["status"] == "Success", "Wrong transfer stopped")
    wait(scheduled["schedule_id"], "Stopped")
    print("PASS admin schedule, manual execution, stale revision rejection and schedule removal")

    archive = work / "archive" / (digest(manifest).removeprefix("sha256:") + ".oci.tar")
    document = json.loads(manifest)
    blobs = [digest(manifest), document["config"]["digest"]]
    blobs.extend(layer["digest"] for layer in document["layers"])
    with tarfile.open(archive) as data:
        for expected in blobs:
            raw = data.extractfile("blobs/sha256/" + expected.removeprefix("sha256:")).read()
            run.check(digest(raw) == expected, "Incorrect archived OCI digest")
    wait(change("run", "restore")["job_id"], "Success")
    repo = "private/restored"
    grant = token(origin, ("admin", admin), repo)
    response = request(origin, grant, "GET", repo + "/manifests/latest")
    run.check(response.content == manifest, "Restored manifest differs")
    for expected in blobs[1:]:
        result = request(origin, grant, "GET", repo + "/blobs/" + expected)
        run.check(digest(result.content) == expected, "Restored blob differs")
    print("PASS pinned SFTP export, digest-pinned import and authenticated OCI round trip")


def main():
    args = run.arguments("jobservice")
    # Harbor's upstream Jobservice binds :port. Refuse before launching any services.
    run.check([name for _, name in socket.if_nameindex()] == ["lo"], "Isolated loopback namespace required")
    print("Testing Jobservice sha256", hashlib.sha256(args.jobservice.read_bytes()).hexdigest())
    with run.fixture() as (work, env, ca, key), sftp(work) as ssh:
        port = run.port()
        service = f"https://{run.IP}:{port}"
        profiles = run.local_file(work / "transfers.json", '{"profiles":[]}')
        core = {}
        with registry(work, args, env, ca, key, core_started=core.update,
                      HARBOR_FEATURE_MANAGEMENT="true", JOBSERVICE_URL=service,
                      HARBOR_TRANSFER_CONFIG=str(profiles)) as (origin, admin, _):
            image = prepare(work, origin, admin, ca, ssh, profiles)
            redis = core["_REDIS_URL_CORE"].rsplit("/", 1)[0] + "/2"
            loggers = [{"name": "STD_OUTPUT", "level": "ERROR"}]
            config = run.local_file(work / "jobs.yml", json.dumps({
                "protocol": "https", "https_config": {"cert": str(ca), "key": str(key)}, "port": port,
                "worker_pool": {"workers": 2, "backend": "redis",
                                "redis_pool": {"redis_url": redis, "namespace": "transfer_test"}},
                "job_loggers": loggers, "loggers": loggers,
            }))
            worker = dict(env)
            for name in ("CORE_URL", "JOBSERVICE_SECRET", "CORE_SECRET", "HARBOR_TRANSFER_CONFIG",
                         "SSL_CERT_FILE", "PGSSLROOTCERT", "KEY_PATH"):
                worker[name] = core[name]
            with run.process("jobservice", work, worker, args.jobservice, "-c", config) as proc:
                run.ready(proc, service + "/api/v1/stats", str(ca), "Jobservice")
                exercise(work, origin, admin, service, core["CORE_SECRET"], image)


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        sys.exit(f"Jobservice check failed. {exc}")
    except Exception as exc:
        sys.exit(f"Jobservice check failed ({type(exc).__name__}). Check local prerequisites.")
