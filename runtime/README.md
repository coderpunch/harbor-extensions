# Minimal server images

Core and Jobservice use scratch images. Both run as UID and GID 10000 with
`/harbor` as the working directory. The build copies the matching upstream
time zone data and Core's migrations, templates, icons and version metadata.
The original `/harbor/harbor_core -mode=migrate` entry point stays available
to Helm migration hooks. The shared [module patch](../features/runtime/020-module-updates.patch)
updates dependencies in the pinned Harbor checkout. Recheck it on every
upstream upgrade.

## Startup

The static launcher executes the matching Harbor binary as PID 1. Jobservice
uses `-c /etc/jobservice/config.yml`. Keep `/tmp` writable by the container
user and mount writable job logs at `/var/log/jobs` when using file logging.
For a read-only container filesystem mount a private temporary volume at
`/tmp`. Ensure the job log volume has the correct permissions.

The default trust bundle is `/etc/ssl/certs/ca-certificates.crt`. An explicit
`SSL_CERT_FILE` overrides it. The launcher adds the following files to a
private temporary copy on startup when present.

- `/etc/harbor/ssl/ca.crt` and `/etc/harbor/ssl/*/ca.crt`
- Files ending in `.crt`, `.ca`, `.ca-bundle` or `.pem` directly in
  `/harbor_cust_cert`

Allow only trusted administrators to mount certificates. Restart replicas
after changing them. Direct executable calls bypass the launcher. For a
migration that needs additional roots, supply a complete CA bundle to the
hook through `SSL_CERT_FILE` or mount the database CA at `PGSSLROOTCERT`.

Health checks use the original HTTP and HTTPS paths on loopback, with
a client certificate for the Jobservice TLS probe. They never use an
outbound proxy or follow redirects. The fallback local probe skips server
identity verification, as in upstream Harbor. This setting is confined to
the health probe.

## Migration from the official images

Keep the default command. Remove any override that runs a shell script or
`/harbor/entrypoint.sh`. There is no shell, curl, external credential helper
or package manager. Use service credentials supported by the client SDKs
and HTTP probes or the built-in health command. Retain the previous image
references and commands together for rollback.

Run `CGO_ENABLED=0 go test runtime/*.go` from the repository root to test
the launcher. Check the migration hook and application and job endpoints
on an isolated installation before rollout.
