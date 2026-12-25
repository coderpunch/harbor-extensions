"""Run the packaged Harbor transfer worker in a disposable loopback-only Linux namespace."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tarfile
import time
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "registry")]
from fixture import digest, push, registry, request, run, token  # noqa: E402
from sftp_fixture import sftp  # noqa: E402

FEATURES = "/api/cp/v1/features"


def tiny_manifest(destination):
    files = [{"object": digest(b"synthetic weights"), "path": "model.safetensors", "size": 17}]
    data = dict(model="demo/tiny", destination=destination, revision="e" * 40, files=files, licenses=["mit"])
    return dict(files=files, licenses=["mit"], digest=digest(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()))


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
                 approved_manifest=tiny_manifest(prefix + "tiny"),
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

    def wait(job_id, status, timeout=25):
        deadline = time.monotonic() + timeout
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
                                   "manifest": tiny_manifest(prefix + "tiny"),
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
    return api, change, wait, archive


def recover(work, service, secret, redis_url, worker, api, change, wait, archive):
    # Only the fixture's private, password-protected Redis DB 2 is touched.
    db = urlsplit(redis_url)
    run.check(db.hostname == run.IP and db.port and db.password and db.path == "/2",
              "Expected disposable scheduler database")
    prefix = "{transfer_test}:"

    def redis(*args):
        return subprocess.check_output(
            ["redis-cli", "--raw", "-h", run.IP, "-p", str(db.port), "-n", "2", *args],
            env=dict(os.environ, REDISCLI_AUTH=db.password), timeout=5, stderr=subprocess.DEVNULL,
            text=True).strip()

    def policies():
        view = run.call(run.session, "GET", service + "/api/v1/jobs/cp-transfer/policies",
                        headers={"Authorization": "Harbor-Secret " + secret}).json()
        run.check(view["complete"] is True, "Incomplete policy list")
        return [p["id"] for p in view["policies"]]

    def repair(schedule_id):
        old = api()["revision"]
        request_body = dict(revision=old, profile="backup", action="repair", scheduleID=schedule_id)
        result = api(request_body)
        run.check(result["history"][0]["action"] == "repair" and result["history"][0]["target"] == "backup"
                  and not result["profiles"][0]["schedule_id"], "Repair was not audited")
        api(request_body, 409)
        run.check(policies() == [], "Policy survived repair")

    rare = "0 0 0 1 1 *"
    with worker():
        run.call(run.session, "GET", service + "/api/v1/jobs/cp-transfer/policies", 401)
        # Simulate losing a settings commit after Jobservice accepted the request.
        params = dict(profile="backup", fingerprint=api()["profiles"][0]["profileFingerprint"])
        request_body = dict(job=dict(name="CP_TRANSFER", parameters=params,
                                     metadata=dict(kind="Periodic", cron_spec=rare, unique=False)))

        def launch(expected):
            return run.call(run.session, "POST", service + "/api/v1/jobs", expected,
                            headers={"Authorization": "Harbor-Secret " + secret}, json=request_body)

        untracked = launch(202).json()["job"]["id"]
        profile = api()["profiles"][0]
        run.check(profile["schedule_status"] == "Untracked" and profile["schedule_id"] == untracked,
                  "Untracked execution not surfaced")
        launch(500)
        adopted = change("schedule", "backup", schedule=rare)["schedule_id"]
        run.check(adopted == untracked and policies() == [untracked], "Duplicated an untracked policy")
        api(dict(action="repair", profile="backup", revision=api()["revision"], scheduleID=adopted), 409)
        change("stop", "backup")
        repair(launch(202).json()["job"]["id"])
        print("PASS orphaned policy discovery, duplicate refusal, exact adoption and audited retirement")
        live = change("schedule", "backup", schedule=rare)["schedule_id"]
        run.check(policies() == [live], "Expected one policy")
    key = prefix + "job_stats:" + live
    run.check(redis("HGET", key, "id") == live and redis("DEL", key) == "1", "Could not expire fixture stats")
    with worker():
        view = api()
        run.check(view["profiles"][0]["schedule_status"] == "Missing" and
                  view["profiles"][0]["schedule_active"] and policies() == [live],
                  "Expected a live policy with missing statistics after restart")
        api(dict(action="repair", profile="backup", revision=view["revision"], scheduleID="e" * 24), 409)
        run.check(policies() == [live], "Wrong handle affected a live policy")
        repair(live)
        orphan = change("schedule", "backup", schedule=rare)["schedule_id"]
        run.check(policies() == [orphan], "Replacement policy missing")
    print("PASS restart, lost job statistics, stale repair rejection and verified exact policy removal")
    run.check(redis("DEL", prefix + "period:policies") == "1", "Could not expire fixture policy")
    with worker():
        wait(orphan, "Scheduled")
        missing = api()["profiles"][0]
        run.check(missing["schedule_status"] == "Missing" and not missing["schedule_active"],
                  "Stale job statistics confused with an active policy")
        repair(orphan)
        expired = change("schedule", "backup", schedule=rare)["schedule_id"]
        run.check(policies() == [expired], "Replacement policy missing")
    print("PASS lost policy detected despite surviving Scheduled status")
    keys = redis("KEYS", prefix + "*").splitlines()
    run.check(prefix + "period:policies" in keys and all(k.startswith(prefix) for k in keys),
              "Unexpected disposable worker namespace")
    run.check(redis("DEL", *keys) == str(len(keys)), "Could not reset scheduler data")
    with worker():
        run.check(policies() == [], "Expected an empty replacement scheduler")
        missing = api()["profiles"][0]
        run.check(missing["schedule_status"] == "Missing" and not missing["schedule_active"],
                  "Active policy reported on an empty scheduler")
        repair(expired)
        archive.unlink()
        before = (work / "connections").stat().st_size
        epoch = (int(time.time() + 10) // 60 + 1) * 60
        spec = time.strftime("0 %M %H %d %m *", time.gmtime(epoch))
        scheduled = change("schedule", "backup", schedule=spec)["schedule_id"]
        run.check(policies() == [scheduled], "Expected exactly one replacement")
        wait(f"{scheduled}@{epoch}", "Success", timeout=100)
        change("stop", "backup")
        run.check(archive.is_file() and (work / "connections").stat().st_size == before + 1 and policies() == [],
                  "Expected one timed SFTP transfer")
    print("PASS empty scheduler recovery, one replacement and one timed SFTP execution")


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

            @contextlib.contextmanager
            def start_worker():
                with run.process("jobservice", work, worker, args.jobservice, "-c", config) as proc:
                    run.ready(proc, service + "/api/v1/stats", str(ca), "Jobservice")
                    yield

            with start_worker():
                checks = exercise(work, origin, admin, service, core["CORE_SECRET"], image)
            recover(work, service, core["CORE_SECRET"], redis, start_worker, *checks)


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        sys.exit(f"Jobservice check failed. {exc}")
    except Exception as exc:
        sys.exit(f"Jobservice check failed ({type(exc).__name__}). Check local prerequisites.")
