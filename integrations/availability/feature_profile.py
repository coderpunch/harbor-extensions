"""Compile a closed, non-secret feature profile for the pinned Harbor HA chart."""
from dataclasses import dataclass, field
import gzip
import hashlib
import io
import json
import re
import tarfile


CHART = "6b7caf06c86ea94ef00aa6519769b48f634ecc3375ac68db4af724638bd03ae2"
CP12_CHART = "ee2a33740216ef8bd79f994b6b81fbedf0c64480ff40bb146f83475beffa9eb0"
SCHEMA = "coderpunch.harbor/features-v1"
ROOT = "/etc/harbor/extensions"
PORTAL = "/usr/share/nginx/html/cp/features.json"
FLAGS = {"management": "HARBOR_FEATURE_MANAGEMENT", "organizations": "HARBOR_ORGANIZATIONS",
         "reports": "HARBOR_SECURITY_REPORTS"}
CONFIGS = {
    "workloadIdentity": "HARBOR_WORKLOAD_IDENTITY_CONFIG",
    "saml": "HARBOR_SAML_CONFIG",
    "links": "HARBOR_LINKED_PROJECTS_CONFIG",
    "packages": "HARBOR_PACKAGE_REPOSITORIES_CONFIG",
    "audit": "HARBOR_AUDIT_EXPORT_CONFIG",
    "pullPolicy": "HARBOR_PULL_POLICY_CONFIG",
    "immutability": "HARBOR_CONDITIONAL_IMMUTABILITY_CONFIG",
    "transfers": "HARBOR_TRANSFER_CONFIG",
}
PUBLIC = {"branding", "bookmarks", "workloadIdentity", "saml", "organizations",
          "reports", "packages", "administration"}
TEMPLATES = {
    "core": "harbor/templates/core/core-dpl.yaml",
    "jobservice": "harbor/templates/jobservice/jobservice-dpl.yaml",
    "portal": "harbor/templates/portal/deployment.yaml",
}


def check(ok, message):
    if not ok:
        raise ValueError(message)


def fields(obj, allowed):
    check(isinstance(obj, dict) and set(obj) <= set(allowed), "Unknown feature field or invalid object")
    return obj


def switches(obj, allowed):
    fields(obj, allowed)
    check(all(type(v) is bool for v in obj.values()), "Expected boolean feature flags")
    return obj


def decimal(value, lo, hi):
    check(type(value) is int and lo <= value <= hi, "Feature setting outside supported range")
    return str(value)


@dataclass
class Profile:
    env: dict = field(default_factory=dict)
    mounts: dict = field(default_factory=dict)
    volumes: dict = field(default_factory=dict)
    portal: dict = field(default_factory=dict)

    def add_env(self, component, key, value):
        self.env.setdefault(component, []).append({"name": key, "value": value})

    def mount(self, component, volume, path, source, **extra):
        self.volumes.setdefault(component, []).append({"name": volume, **source})
        self.mounts.setdefault(component, []).append(
            {"name": volume, "mountPath": path, "readOnly": True, **extra})

    def secret(self, name, spec):
        fields(spec, {"name", "files"})
        secret = spec.get("name")
        check(isinstance(secret, str) and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", secret),
              "Expected a Secret name using one DNS label")
        check(not secret.startswith("ha-"), "Reserved HA Secret prefix")
        files = spec.get("files", [])
        check(isinstance(files, list) and len(files) <= 64
              and all(isinstance(k, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,126}", k)
                      and k != "config.json" for k in files) and len(set(files)) == len(files),
              "Expected unique companion filenames")
        if name == "saml":
            check(len(files) == 1, "SAML requires one IdP signing certificate file")
        if name == "worker":
            check(files, "Worker Secret needs explicit keys")
            components = ("jobservice",)
        elif name == "transfers":
            check(not files, "Transfer credentials belong in the separate worker Secret")
            components = ("core", "jobservice")
        else:
            components = ("core",)
        keys = ([] if name == "worker" else ["config.json"]) + sorted(files)
        source = {"secret": {"secretName": secret, "defaultMode": 0o440,
                             "items": [{"key": k, "path": k} for k in keys]}}
        path = ROOT + "/" + name
        for component in components:
            self.mount(component, "cp-" + name.lower(), path, source)
            if name in CONFIGS:
                self.add_env(component, CONFIGS[name], path + "/config.json")
        return secret


def compile_profile(doc):
    """Only fixed workloads, environment keys, mount roots and typed switches are expressible."""
    fields(doc, {"schema", "core", "jobSpreadSeconds", "secrets", "portal"})
    check(doc.get("schema") == SCHEMA, "Unsupported feature profile schema")
    core = fields(doc.get("core", {}), set(FLAGS) | {"reportMaxAgeHours", "portalDefaults"})
    secrets = fields(doc.get("secrets", {}), set(CONFIGS) | {"worker"})
    portal = switches(doc.get("portal", {}), PUBLIC)
    profile = Profile()
    for name, env in FLAGS.items():
        if name in core:
            check(type(core[name]) is bool, "Core flags must be booleans")
            profile.add_env("core", env, json.dumps(core[name]))
    if "reportMaxAgeHours" in core:
        check(core.get("reports"), "Report freshness requires reporting")
        profile.add_env("core", "HARBOR_REPORT_MAX_AGE_HOURS", decimal(core["reportMaxAgeHours"], 1, 8760))
    if "portalDefaults" in core:
        check(core.get("management") and portal.get("administration"),
              "Portal defaults require management and the administration flag")
        defaults = switches(core["portalDefaults"], {"branding", "bookmarks", "workloadIdentity"})
        check(not defaults.get("workloadIdentity") or "workloadIdentity" in secrets,
              "Workload identity default requires a configuration Secret")
        profile.add_env("core", "HARBOR_PORTAL_DEFAULTS", json.dumps(defaults, sort_keys=True, separators=(",", ":")))
    if "jobSpreadSeconds" in doc:
        profile.add_env("jobservice", "HARBOR_JOB_SPREAD_SECONDS", decimal(doc["jobSpreadSeconds"], 0, 59))
    check(("worker" in secrets) == ("transfers" in secrets), "Pair transfers with worker credentials")
    check("transfers" not in secrets or core.get("management"), "Transfers require feature management")
    names = [profile.secret(k, secrets[k]) for k in sorted(secrets)]
    check(len(names) == len(set(names)), "Use distinct Secrets per feature")
    for key in ("organizations", "reports", "administration"):
        check(not portal.get(key) or core.get("management" if key == "administration" else key),
              "Portal switch requires its Core feature")
    for key in ("saml", "packages", "workloadIdentity"):
        check(not portal.get(key) or key in secrets, "Portal switch requires its configuration Secret")
    if portal:
        profile.portal = {k: portal.get(k, False) for k in sorted(PUBLIC)}
        profile.mount("portal", "cp-flags", PORTAL,
                      {"configMap": {"name": "{{ .Release.Name }}-cp-flags", "defaultMode": 0o444}},
                      subPath="features.json")
    check(profile.env or profile.mounts, "Empty feature profile")
    return profile


def insert(text, line, items):
    # All interpolated strings are fixed constants or validated names. Secret
    # material and user-provided YAML or template fragments never enter the chart.
    marker = line + "\n"
    check(text.count(marker) == 1, "Unexpected deployment template in pinned chart")
    indent = line[:len(line) - len(line.lstrip())]
    return text.replace(marker, marker + "".join(indent + "- " + json.dumps(v) + "\n" for v in items))


def secret_guard(volumes):
    # Only Helm knows the rendered release prefix. Prevent a feature mount
    # from selecting one of the chart's generated application Secrets.
    names = [json.dumps(v["secret"]["secretName"]) for v in volumes if "secret" in v]
    if not names:
        return ""
    components = ("core", "jobservice", "registry", "registryCtl", "exporter")
    generated = " ".join(f'(include "harbor.{k}" $)' for k in components)
    return ("{{- range list " + " ".join(names) + " -}}\n"
            "{{- if has . (list " + generated + ") -}}\n"
            '{{- fail "Feature Secret collides with generated Harbor Secret" -}}\n'
            "{{- end -}}{{- end -}}\n")


def chart_bytes(chart, profile, *, cp12=False):
    """Add only explicit file mounts and public flags to the verified upstream templates."""
    raw = chart.read_bytes()
    # Only the custom migration's frozen source profile uses 1.19.5.
    expected = CP12_CHART if cp12 else CHART
    check(hashlib.sha256(raw).hexdigest() == expected, "Unexpected upstream HA chart checksum")
    check(not cp12 or not profile.portal, "Unsupported cp.12 Portal changes")
    if not profile.mounts:
        return raw
    # The pinned Harbor charts have extraEnvVars but no extra volume support.
    # Build the same input for install, preview and apply, without runner plugins.
    patches = {TEMPLATES[k]: k for k in profile.mounts}
    flags = json.dumps(profile.portal, sort_keys=True)
    result = io.BytesIO()
    with (tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as src,
          gzip.GzipFile(fileobj=result, mode="wb", mtime=0) as compressed,
          tarfile.open(fileobj=compressed, mode="w") as out):
        for entry in src:
            check(entry.isfile(), "Expected regular chart members")
            data = src.extractfile(entry).read()
            if entry.name in patches:
                component = patches.pop(entry.name)
                text = insert(data.decode(), "        volumeMounts:", profile.mounts[component])
                text = insert(text, "      volumes:", profile.volumes[component])
                if component == "portal":
                    digest = hashlib.sha256(flags.encode()).hexdigest()
                    marker = "      annotations:\n"
                    check(text.count(marker) == 1, "Unexpected Portal template")
                    text = text.replace(marker, marker + f'        checksum/cp-flags: "{digest}"\n')
                data = (secret_guard(profile.volumes[component]) + text).encode()
            entry.size = len(data)
            out.addfile(entry, io.BytesIO(data))
        check(not patches, "Missing feature deployment template")
        if profile.portal:
            config = ("apiVersion: v1\nkind: ConfigMap\nmetadata:\n"
                      "  name: {{ .Release.Name }}-cp-flags\ndata:\n"
                      f"  features.json: '{flags}'\n").encode()
            info = tarfile.TarInfo("harbor/templates/portal/cp-flags.yaml")
            info.size = len(config)
            out.addfile(info, io.BytesIO(config))
    return result.getvalue()
