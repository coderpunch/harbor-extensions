"""Exercise real private OCI pushes, pulls and authorization with disposable services."""
import json
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import system_robot  # noqa: E402
from fixture import digest, push, registry, request, run, token  # noqa: E402

REPO = "private/app"
TAG = REPO + "/manifests/latest"


def exercise(origin, admin, limit_ms):
    def create(path, body):
        return run.call(run.session, "POST", origin + "/api/v2.0/" + path, 201, json=body,
                        headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"},
                        auth=("admin", admin))

    create("projects", {"project_name": "private", "metadata": {"public": "false"}})
    robot = create("robots", {
        "name": "reader", "duration": 1, "level": "project",
        "permissions": [{"kind": "project", "namespace": "private",
                         "access": [{"resource": "repository", "action": "pull"}]}],
    }).json()
    image = push(origin, admin, REPO, payload=os.urandom(65536))
    doc = json.loads(image)
    blobs = [doc["config"], *doc["layers"]]
    run.session.cookies.clear()
    anonymous = token(origin, None, REPO)
    request(origin, anonymous, "GET", TAG, 401)
    request(origin, anonymous, "GET", REPO + "/blobs/" + blobs[-1]["digest"], 401)
    reader = token(origin, (robot["name"], robot["secret"]), REPO)
    request(origin, reader, "POST", REPO + "/blobs/uploads/", 401, b"")
    print("PASS anonymous manifest and layer access denied, read-only robot upload denied")

    def pull(reference):
        result = request(origin, reader, "GET", reference)
        run.check(result.content == image, "unexpected manifest bytes")
        for descriptor in blobs:
            data = request(origin, reader, "GET", REPO + "/blobs/" + descriptor["digest"]).content
            run.check(len(data) == descriptor["size"] and digest(data) == descriptor["digest"],
                      "unexpected object size or digest")

    head = request(origin, reader, "HEAD", TAG)
    run.check(head.headers["Docker-Content-Digest"] == digest(image), "tag digest mismatch")
    pull(REPO + "/manifests/" + digest(image))
    print("PASS private OCI push, tag resolution, digest pull and config/layer verification")

    # Warmed end-to-end requests through the TLS frontend. Nearest-rank p95
    # discards one scheduling outlier. Bound the total run independently.
    durations = []
    deadline = time.monotonic() + 60
    for _ in range(20):
        start = time.monotonic()
        pull(TAG)
        end = time.monotonic()
        run.check(end < deadline, "20 private pulls exceeded 60 seconds")
        durations.append(1000 * (end - start))
    p95 = sorted(durations)[18]
    print(f"Private 64 KiB pull, 20 samples, p95 {p95:.1f} ms, limit {limit_ms} ms")
    run.check(p95 <= limit_ms, "private pull latency exceeded budget")
    print("PASS repeated tag pulls within latency budget")


def main():
    args = run.arguments()
    limit_ms = int(os.getenv("HARBOR_TEST_PULL_P95_MS", "500"))
    run.check(1 <= limit_ms <= 5000, "HARBOR_TEST_PULL_P95_MS must be between 1 and 5000")
    with run.fixture() as (work, env, ca, key):
        with system_robot.issuer(work, ca, key) as (policy, signing):
            with registry(work, args, env, ca, key, HARBOR_FEATURE_MANAGEMENT="true",
                          HARBOR_WORKLOAD_IDENTITY_CONFIG=str(policy)) as (origin, admin, public):
                exercise(origin, admin, limit_ms)
                system_robot.exercise(origin, admin, public, signing)


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        sys.exit(f"Registry check failed. {exc}")
    except Exception as exc:
        # Never include response bodies, upload URLs or credentials in CI logs.
        sys.exit(f"Registry check failed ({type(exc).__name__}). Check local prerequisites.")
