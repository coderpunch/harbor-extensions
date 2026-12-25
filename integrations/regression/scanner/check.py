"""Exercise a real Trivy adapter, Jobservice, Core and Distribution using disposable storage."""
import base64
from contextlib import contextmanager
import csv
from dataclasses import dataclass
import hashlib
import io
import json
from pathlib import Path
import socket
import subprocess
import sys
import time
from urllib.parse import urlencode, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "registry"))
from fixture import digest, push, registry, request, run, token  # noqa: E402

ORGS = "/api/cp/v1/organizations"
REPORTS = "/api/cp/v1/reports"
V2 = "/api/v2.0"
GIB = 1 << 30


@contextmanager
def workers(args, work, env, ca, key, core, port, service):
    redis = core["_REDIS_URL_CORE"].rsplit("/", 1)[0]
    loggers = [{"name": "STD_OUTPUT", "level": "ERROR"}]
    config = run.local_file(work / "jobs.yml", json.dumps({
        "protocol": "https", "https_config": {"cert": str(ca), "key": str(key)}, "port": port,
        "worker_pool": {"workers": 4, "backend": "redis",
                        "redis_pool": {"redis_url": redis + "/2", "namespace": "scanner_test"}},
        "job_loggers": loggers, "loggers": loggers,
    }))
    worker = dict(env)
    for name in ("CORE_URL", "JOBSERVICE_SECRET", "CORE_SECRET", "SSL_CERT_FILE", "PGSSLROOTCERT", "KEY_PATH"):
        worker[name] = core[name]
    (work / "reports").mkdir()
    db = work / "cache" / "db"
    db.mkdir(parents=True)
    for name in ("trivy.db", "metadata.json"):
        (db / name).symlink_to(args.scanner / "db" / name)
    address = f"{run.IP}:{run.port()}"
    adapter = dict(env, SSL_CERT_FILE=str(ca), SCANNER_API_SERVER_ADDR=address, SCANNER_LOG_LEVEL="warn",
                   SCANNER_TRIVY_CACHE_DIR=str(db.parent), SCANNER_TRIVY_REPORTS_DIR=str(work / "reports"),
                   SCANNER_TRIVY_SKIP_UPDATE="true", SCANNER_TRIVY_SKIP_JAVA_DB_UPDATE="true",
                   SCANNER_TRIVY_SKIP_VEX_REPO_UPDATE="true", SCANNER_TRIVY_OFFLINE_SCAN="true",
                   SCANNER_TRIVY_SECURITY_CHECKS="vuln", SCANNER_REDIS_URL=redis + "/5")
    url = "http://" + address
    with run.process("jobservice", work, worker, args.jobservice, "-c", config) as jobs, \
            run.process("scanner", work, adapter, "scanner-trivy") as scanner:
        run.ready(jobs, service + "/api/v1/stats", str(ca), "Jobservice")
        run.ready(scanner, url + "/probe/healthy", True, "Trivy adapter")
        run.loopback_only(scanner.pid, "Trivy adapter")
        yield url


@dataclass(frozen=True)
class Image:
    project: str
    tag: str
    manifest: bytes

    @property
    def digest(self):
        return digest(self.manifest)

    @property
    def repo(self):
        return self.project + "/fixture"

    def artifact(self, reference=None):
        return f"{V2}/projects/{self.project}/repositories/fixture/artifacts/{reference or self.tag}"


def sign_and_verify(work, env, ca, origin, admin, image):
    """Use a fresh key. No remote signing service, public log or external credentials."""
    host = urlsplit(origin).netloc
    auth = base64.b64encode((":".join(admin)).encode()).decode()
    run.local_file(work / "config.json", json.dumps({"auths": {host: {"auth": auth}}}))
    client = dict(env, SSL_CERT_FILE=str(ca), COSIGN_PASSWORD=run.random_value(), DOCKER_CONFIG=str(work))
    offline = Path(__file__).resolve().parents[3] / "signing/private.json"
    ref = f"{host}/{image.repo}@{image.digest}"
    with (work / "signature.log").open("wb") as log:
        for cmd in (["generate-key-pair"],
                    ["sign", "--yes", "--key", "cosign.key", "--signing-config", str(offline), ref],
                    ["verify", "--key", "cosign.pub", "--rekor-threshold=0", "--timestamp-threshold=0", ref]):
            result = subprocess.run(["cosign", *cmd], cwd=work, env=client, timeout=50,
                                    stdout=log, stderr=log)
            run.check(result.returncode == 0, "cosign " + cmd[0] + " failed")


def pull(origin, login, image, expected=200, violation=None):
    run.session.cookies.clear()
    grant = token(origin, login, image.repo)
    for reference in (image.tag, image.digest):
        path = image.repo + "/manifests/" + reference
        request(origin, grant, "HEAD", path, expected)
        response = request(origin, grant, "GET", path, expected)
        if expected == 200:
            run.check(response.content == image.manifest, "Unexpected manifest for " + image.tag)
        elif expected == 412:
            [error] = response.json()["errors"]
            run.check(error["code"] == "PROJECTPOLICYVIOLATION" and violation in error["message"],
                      "Wrong rejection reason for " + image.tag)
    if expected == 200:
        manifest = json.loads(image.manifest)
        for blob in [manifest["config"], *manifest["layers"]]:
            data = request(origin, grant, "GET", image.repo + "/blobs/" + blob["digest"]).content
            run.check(digest(data) == blob["digest"], "Blob digest mismatch for " + image.tag)


def exercise(work, env, ca, origin, password, scanner):
    admin = ("admin", password)

    def api(auth, path, expected=200, body=None):
        run.session.cookies.clear()
        return run.call(run.session, "GET" if body is None else "POST", origin + path, expected,
                        auth=auth, headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"}, json=body)

    def create(resource, body):
        result = api(admin, V2 + "/" + resource, 201, body)
        return result.headers["Location"].rsplit("/", 1)[1]

    uid = create("scanners", {"name": "local-trivy", "url": scanner})
    [installed] = api(admin, V2 + "/scanners").json()
    run.check(installed["uuid"] == uid and installed["is_default"], "Trivy is not the default scanner")
    users, projects = {}, {}
    for name in ("north", "south"):
        secret = run.random_value() + "1Ab!"
        login = "user" + name
        users[name] = (login, secret)
        member = int(create("users", dict(username=login, email=login + "@example.test",
                                          realname="Test " + name, password=secret)))
        items = []
        for project in (("north", "short") if name == "north" else ("south",)):
            pid = create("projects", {"project_name": project, "storage_limit": 3 * GIB,
                                      "metadata": {"public": "false", "auto_scan": "false"}})
            projects[project] = int(pid)
            items.append(dict(project_id=int(pid), name=project, quota_gib=1))
        org = dict(name=name, budget_gib=3, revision="0", projects=items,
                   members=[dict(username=login, user_id=member, role="guest")])
        api(admin, ORGS, 200, dict(action="save", organization=org))

    def policy(name, **controls):
        org = next(o for o in api(admin, ORGS).json()["organizations"] if o["name"] == name)
        api(admin, ORGS, 200, dict(action="save", organization=dict(org, policy=controls)))

    def publish(project, tag, name=None, version="1.0.0"):
        package = name or ("cp-test-" + tag)
        content = json.dumps({"name": package, "version": version}).encode()
        run.session.cookies.clear()
        data = push(origin, password, project + "/fixture", tag, content,
                    filename="app/node_modules/" + package + "/package.json")
        return Image(project, tag, data)

    def scan(image, *, sbom=False, previous=None):
        endpoint = image.artifact() + "?with_scan_overview=true&with_sbom_overview=true"
        limit = time.monotonic() + 90
        while time.monotonic() < limit:
            doc = api(admin, endpoint).json()
            run.check(doc["digest"] == image.digest, "Scan target changed")
            reports = list((doc.get("scan_overview") or {}).values())
            state = (doc.get("sbom_overview") or {}) if sbom else (reports[0] if reports else {})
            if state.get("scan_status") == "Success" and (sbom or state["report_id"] != previous):
                run.check(state["scanner"]["name"] == "Trivy", "Unexpected scanner")
                return state
            run.check(state.get("scan_status") not in ("Error", "Stopped"), "Scanner job failed for " + image.tag)
            time.sleep(0.5)
        raise RuntimeError("Scanner job timeout for " + image.tag)

    def assess(image, state, decision, reason=""):
        params = dict(project=projects[image.project], repository=image.repo, digest=image.digest)
        path = REPORTS + "/assessment?"
        api(users["north"], path + urlencode(params), 403)
        api(admin, path + urlencode(dict(params, organization="south")), 404)
        evidence = api(admin, path + urlencode(dict(params, organization="north"))).json()
        run.check(evidence["policy"] == decision and reason in evidence["reason"]
                  and evidence["digest"] == image.digest and evidence["evaluated_at"],
                  "Mismatch in additional scan policy assessment for " + image.tag)
        if state:
            run.check(evidence["status"] == "Success" and evidence["scanner_uuid"] == uid
                      and evidence["report_uuid"] == state["report_id"] and evidence["mime_type"]
                      and evidence["scan_generated_at"] and evidence["scanned_at"],
                      "Unexpected report selected for " + image.tag)
        else:
            run.check(not evidence["report_uuid"], "Unexpected scan for " + image.tag)
        return evidence

    def export(suffix=""):
        path = REPORTS + "/export?organization=north" + suffix
        api(users["south"], path, 403)
        result = api(admin, path)
        run.check(result.headers["Content-Type"].startswith("text/csv"), "Expected CSV")
        return list(csv.DictReader(io.StringIO(result.content.decode("utf-8-sig"))))

    north, south = users["north"], users["south"]
    # These are inert package manifests. No application code is installed or executed.
    policy("north", auto_scan=True, auto_sbom_generation=True)
    policy("south", auto_scan=True, block_severity="high")
    clean = publish("north", "clean")
    blocked = publish("north", "blocked", "lodash", "4.17.10")
    unsigned = publish("north", "unsigned")
    expired = publish("short", "expired")
    other = publish("south", "other")
    south_risk = publish("south", "south-risk", "lodash", "4.17.11")

    states = {img: scan(img) for img in (clean, blocked, unsigned, expired, other, south_risk)}
    for img in (clean, unsigned, expired, other):
        run.check(states[img]["summary"]["total"] == 0, "Unexpected finding on " + img.tag)
    for img in (blocked, south_risk):
        counts = states[img]["summary"]["summary"]
        run.check(counts.get("High", 0) + counts.get("Critical", 0) > 0, "Missing expected lodash findings")
    print("PASS inherited scan on push with clean and vulnerable artifacts in both organizations")

    for img, name, version in ((clean, "cp-test-clean", "1.0.0"), (blocked, "lodash", "4.17.10")):
        accessory = scan(img, sbom=True)["sbom_digest"]
        endpoint = img.artifact(accessory) + "/additions/sbom"
        api(south, endpoint, 403)
        sbom = api(north, endpoint).json()
        packages = sbom["packages"]
        run.check(sbom["spdxVersion"].startswith("SPDX-") and
                  any(p["name"].endswith("@" + img.digest) for p in packages) and
                  any(p["name"] == name and p.get("versionInfo") == version for p in packages),
                  "SBOM package or subject mismatch for " + img.tag)
    print("PASS real SPDX SBOM retrieval and digest, package and version checks")
    policy("north")
    missing = publish("north", "missing")
    # Let the one-second policy expire even on a very fast runner.
    time.sleep(1.1)
    evidence = {
        clean: assess(clean, states[clean], "allow"),
        blocked: assess(blocked, states[blocked], "deny", "violates"),
        missing: assess(missing, None, "deny", "No vulnerability report"),
        expired: assess(expired, states[expired], "deny", "expired"),
        unsigned: assess(unsigned, states[unsigned], "allow"),
    }
    for image, result in evidence.items():
        if result["policy"] == "deny":
            pull(origin, north, image, 412, result["reason"])
        else:
            pull(origin, north, image)
    pull(origin, south, other)
    pull(origin, south, south_risk, 412, "current image with")
    pull(origin, south, clean, 401)
    pull(origin, north, other, 401)
    print("PASS tag and digest pulls, verified blobs, native and additional denials, stale and missing scans")

    sign_and_verify(work, env, ca, origin, admin, clean)
    policy("north", require_cosign=True, block_severity="high")
    pull(origin, north, clean)
    pull(origin, north, unsigned, 412, "cosign")
    pull(origin, south, clean, 401)
    pull(origin, south, other)
    print("PASS Cosign verification, signature requirement and tenant isolation")

    api(admin, clean.artifact() + "/scan", 202, {"scan_type": "vulnerability"})
    refreshed = scan(clean, previous=states[clean]["report_id"])
    run.check(refreshed["summary"]["total"] == 0, "Rescan findings changed")
    evidence[clean] = assess(clean, refreshed, "allow")
    pull(origin, north, clean)
    rows = export("&kind=coverage")
    coverage = {row["digest"]: row for row in rows}
    run.check(len(rows) == len(evidence) and set(coverage) == {i.digest for i in evidence},
              "Scoped coverage omitted or leaked artifacts")
    for image, result in evidence.items():
        row = coverage[image.digest]
        run.check(row["project"] == image.project and row["organization"] == "north" and
                  row["report_uuid"] == result["report_uuid"] and row["scanner_uuid"] == uid and
                  row["scan_generated_at"] == (result["scan_generated_at"] or "") and
                  row["mime_type"] == result["mime_type"], "Coverage evidence mismatch for " + image.tag)
        # The dashboard age threshold is independent of the one-second pull policy.
        expected = "missing" if image == missing else "fresh"
        allow = "false" if image in (blocked, missing) else "true"
        run.check(row["status"] == expected and row["passing"] == allow,
                  "Coverage disagrees with scan results for " + image.tag)
    findings = export()
    run.check(len(findings) == states[blocked]["summary"]["total"] and
              all(r["digest"] == blocked.digest and r["report_uuid"] == evidence[blocked]["report_uuid"]
                  and r["scanner_uuid"] == uid and r["organization"] == "north" and
                  r["package"] == "lodash" and r["version"] == "4.17.10" and r["cve"] for r in findings),
              "Scoped findings differ from Trivy or include south tenant data")
    print(f"PASS rescan, assessment and scoped exports of {len(rows)} images and {len(findings)} findings")


def main():
    args = run.arguments("jobservice", "scanner")
    run.check([name for _, name in socket.if_nameindex()] == ["lo"], "Isolated loopback namespace required")
    print("Testing Jobservice sha256", hashlib.sha256(args.jobservice.read_bytes()).hexdigest())
    with run.fixture() as (work, env, ca, key):
        port = run.port()
        service = f"https://{run.IP}:{port}"
        core = {}
        rules = run.local_file(work / "rules.json", json.dumps({"projects": [
            dict(project=p, max_scan_age=age, deny_at="High") for p, age in (("north", "1h"), ("short", "1s"))]}))
        with registry(work, args, env, ca, key, core_started=core.update, JOBSERVICE_URL=service,
                      HARBOR_ORGANIZATIONS="true", HARBOR_SECURITY_REPORTS="true",
                      HARBOR_PULL_POLICY_CONFIG=str(rules),
                      QUOTA_UPDATE_PROVIDER="db", CONTENT_TRUST_LEGACY_SIGNER_PULL_ENABLED="false") as site:
            with workers(args, work, env, ca, key, core, port, service) as scanner:
                exercise(work, env, ca, *site[:2], scanner)


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        sys.exit(f"Scanner check failed. {exc}")
    except Exception as exc:
        sys.exit(f"Scanner check failed ({type(exc).__name__}). Check local prerequisites.")
