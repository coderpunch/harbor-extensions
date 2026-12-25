#!/usr/bin/env python3
"""Generate a secret-free Helm values file for one independent Harbor site."""
import argparse
import json
from pathlib import Path
import re
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from feature_profile import chart_bytes, compile_profile

CUSTOM = ("core", "portal", "jobservice")
OFFICIAL = ("registry", "registryctl", "exporter")
DNS_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"


def read_json(path):
    def distinct(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate JSON key")
        return result
    return json.loads(path.read_text(), object_pairs_hook=distinct)


def hostname(value):
    return (isinstance(value, str) and len(value) <= 253
            and all(re.fullmatch(DNS_LABEL, label) for label in value.split(".")))


def redis_env(name, key):
    # Never use redis.external.existingSecret. Chart 1.20.0 resolves it with
    # lookup and embeds the credentials in ConfigMaps on a connected render.
    return {"name": name, "valueFrom": {"secretKeyRef": {"name": "ha-redis", "key": key}}}


def generate(site, release, digests, features=None):
    if not re.fullmatch(r"v2\.16\.0-cp\.[1-9][0-9]*(?:\.[1-9][0-9]*)?", release):
        raise ValueError("expected a published v2.16.0-cp.N release")
    if digests is not None:
        if (not isinstance(digests, dict) or set(digests) != set(CUSTOM + OFFICIAL)
                or not all(isinstance(d, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", d)
                           for d in digests.values())):
            raise ValueError("provide one SHA-256 index digest for each of " + ", ".join(CUSTOM + OFFICIAL))

    def tag(component):
        value = release if component in CUSTOM else "v2.16.0"
        return value if digests is None else value + "@" + digests[component]

    keys = {"host", "ingressClass", "postgres", "redis", "bucket", "region"}
    if (not isinstance(site, dict) or set(site) != keys
            or not all(hostname(site[k]) for k in keys)
            or not 3 <= len(site["bucket"]) <= 63):
        raise ValueError("expected only the six DNS-compatible fields in site.example.json")

    # The chart inserts the per-deployment selector into each spread constraint.
    def replicas(cpu=None, memory=None):
        return {
            "replicas": 3,
            "podDisruptionBudget": {"enabled": True, "minAvailable": 2},
            "topologySpreadConstraints": [
                {"maxSkew": 1, "topologyKey": key, "whenUnsatisfiable": "DoNotSchedule"}
                for key in ("topology.kubernetes.io/zone", "kubernetes.io/hostname")],
            **({"resources": {"requests": {"cpu": cpu, "memory": memory}}} if cpu else {}),
        }

    values = {
        "externalURL": "https://" + site["host"],
        "expose": {
            "type": "ingress",
            "ingress": {"className": site["ingressClass"], "hosts": {"core": site["host"]}},
            "tls": {"enabled": True, "certSource": "secret", "secret": {"secretName": "ha-edge-tls"}},
        },
        "internalTLS": {
            "enabled": True, "certSource": "secret", "strong_ssl_ciphers": True,
            **{c: {"secretName": "ha-" + c + "-tls"} for c in (*CUSTOM, "registry")},
        },
        "caBundleSecretName": "ha-ca",
        "imagePullSecrets": [{"name": "ha-ghcr"}],
        "existingSecretAdminPassword": "ha-admin",
        "existingSecretSecretKey": "ha-encryption",
        "updateStrategy": {"type": "RollingUpdate"},
        "database": {
            "type": "external", "maxOpenConns": 40, "maxIdleConns": 8,
            "external": {"host": site["postgres"], "port": "5432", "username": "harbor",
                         "coreDatabase": "registry", "sslmode": "verify-full", "existingSecret": "ha-postgres"},
        },
        "redis": {"type": "external", "external": {
            "addr": site["redis"] + ":6379", "tlsOptions": {"enable": True}}},
        "persistence": {"enabled": True, "imageChartStorage": {
            "type": "s3", "disableredirect": True,
            "s3": {"region": site["region"], "bucket": site["bucket"], "existingSecret": "ha-s3",
                   "secure": True, "encrypt": True, "v4auth": True}}},
        "core": {
            **replicas("500m", "512Mi"),
            "existingSecret": "ha-core", "secretName": "ha-signing", "existingXsrfSecret": "ha-xsrf",
            "extraEnvVars": [redis_env("_REDIS_URL_CORE", "core-url"), redis_env("_REDIS_URL_REG", "registry-url")],
        },
        "portal": replicas("100m", "128Mi"),
        "jobservice": {
            **replicas("500m", "512Mi"), "jobLoggers": ["database"], "existingSecret": "ha-jobs",
            "extraEnvVars": [redis_env("JOB_SERVICE_POOL_REDIS_URL", "jobs-url")],
        },
        "registry": {
            **replicas(),
            "existingSecret": "ha-http", "credentials": {"existingSecret": "ha-registry-auth"},
            "registry": {"image": {"tag": tag("registry")},
                         "resources": {"requests": {"cpu": "500m", "memory": "512Mi"}},
                         "extraEnvVars": [redis_env("REGISTRY_REDIS_PASSWORD", "password")]},
            "controller": {"image": {"tag": tag("registryctl")},
                           "resources": {"requests": {"cpu": "100m", "memory": "128Mi"}},
                           "extraEnvVars": [redis_env("REGISTRY_REDIS_PASSWORD", "password")]},
        },
        "metrics": {"enabled": True},
        "exporter": {**replicas("100m", "128Mi"), "image": {"tag": tag("exporter")},
                     "extraEnvVars": [redis_env("HARBOR_REDIS_URL", "jobs-url")]},
        # Register a separate HA scanner at each site before accepting pushes.
        "trivy": {"enabled": False},
    }
    for component in CUSTOM:
        values[component]["image"] = {"repository": "ghcr.io/coderpunch/harbor-" + component,
                                      "tag": tag(component)}
    if features is not None:
        profile = compile_profile(features)
        for component, extra in profile.env.items():
            values[component]["extraEnvVars"].extend(extra)
    return values


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--site", type=Path, required=True)
    parser.add_argument("--release", required=True)
    parser.add_argument("--features", type=Path, help="Reviewed feature profile, without credentials")
    parser.add_argument("--chart", type=Path, help="Original pinned upstream chart when using --features")
    parser.add_argument("--prepared-chart", type=Path, help="New chart file to install alongside the generated values")
    version = parser.add_mutually_exclusive_group(required=True)
    version.add_argument("--digests", type=Path, help="JSON object of image index digests")
    version.add_argument("--preview-unpinned", action="store_true", help="render only for inspection")
    args = parser.parse_args()
    try:
        site = read_json(args.site)
        digests = read_json(args.digests) if args.digests else None
        if args.digests and digests is None:
            raise ValueError("empty digest lock")
        if any((args.features, args.chart, args.prepared_chart)):
            if not all((args.features, args.chart, args.prepared_chart, args.digests)):
                raise ValueError("--features, --chart, --prepared-chart and --digests are required together")
            features = read_json(args.features)
            profile = compile_profile(features)
            result = generate(site, args.release, digests, features)
            data = chart_bytes(args.chart, profile)
            with args.prepared_chart.open("xb") as output:
                output.write(data)
        else:
            result = generate(site, args.release, digests)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    json.dump(result, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
