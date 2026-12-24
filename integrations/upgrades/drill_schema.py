#!/usr/bin/env python3
"""Rehearse Harbor 2.15 and 2.16 database transitions with private PostgreSQL 16 clusters and synthetic data."""
import argparse
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from schema_checks import query


HISTORIES = {
    180: "8d3e9f544d9f0e69d4f1950f62f86275a262d5db07ed6368ee41aca596f4f9ec",
    181: "4ae221f84ed9ee2a94e6e1a62331d7509aeaff0903781f10a4dfe09335010010",
}
TARGET = "44ae8267d523832c743cc6ea541cf97f646f8d0f418061453cd3a73056dc12f8"
# Exercise changed tables, relationships and existing quota settings. All rows
# live exclusively inside the disposable PostgreSQL clusters below.
SEED = """
INSERT INTO harbor_user(user_id,username,password,realname) VALUES (3,'alice','','Alice');
INSERT INTO project(project_id,owner_id,name) VALUES (7,1,'demo');
INSERT INTO project_metadata(project_id,name,value) VALUES (7,'public','false'), (7,'auto_scan','true');
INSERT INTO project_member(project_id,entity_type,entity_id,role) VALUES (7,'u',3,2);
INSERT INTO robot(id,project_id,name,creator_type,creator_ref) VALUES (11,7,'publisher','local',3);
INSERT INTO permission_policy(id,scope,resource,action,effect)
    VALUES (12,'/project/7','repository','pull','allow');
INSERT INTO role_permission(role_type,role_id,permission_policy_id) VALUES ('robot',11,12);
INSERT INTO registry(name,url,access_key) VALUES ('mirror','https://mirror.example.invalid','fixture');
INSERT INTO quota(reference,reference_id,hard) VALUES ('project','7','{"storage":2147483648,"count":-1}');
INSERT INTO quota_usage(id,reference,reference_id,used) VALUES (7,'project','7','{"storage":500000,"count":2}');
INSERT INTO repository(repository_id,name,project_id) VALUES (20,'demo/tool',7);
INSERT INTO artifact(id,project_id,repository_id,repository_name,type,media_type,manifest_media_type,
                     artifact_type,digest)
    VALUES (31,7,20,'demo/tool','IMAGE','config','manifest','config','sha256:'||repeat('a',64)),
           (32,7,20,'demo/tool','IMAGE','config','manifest','config','sha256:'||repeat('b',64));
INSERT INTO tag(repository_id,artifact_id,name) VALUES (20,31,'stable');
INSERT INTO artifact_accessory(artifact_id,subject_artifact_id,type,digest)
    VALUES (32,31,'signature.cosign','sha256:'||repeat('b',64));
INSERT INTO sbom_report(uuid,artifact_id,registration_uuid,mime_type,media_type,report)
    VALUES ('example',31,'fixture','application/spdx+json','json','{"sbom_digest":"local"}');
"""

# Exclude the columns added in 0190. All other fixture data, including IDs,
# timestamps and JSON values, must match both after migration and after restore.
TABLES = ("harbor_user", "project", "project_metadata", "project_member", "robot", "permission_policy",
          "role_permission", "registry", "quota", "quota_usage", "repository", "artifact", "tag", "sbom_report")
SNAPSHOT = "\n".join(f"SELECT to_jsonb(t) FROM {name} t ORDER BY 1;" for name in TABLES) + """
SELECT to_jsonb(t)-'source' FROM artifact_accessory t ORDER BY 1;
SELECT role_id, name, role_code, role_mask FROM role ORDER BY role_id;
"""

# The role itself is cluster-local and must exist before restoring its grants.
PROBE_GRANTS = """
GRANT SELECT ON schema_migrations, role TO schema_reader;
GRANT SELECT (role) ON project_member TO schema_reader;
GRANT SELECT (report) ON sbom_report TO schema_reader;
"""

CHECK_CONSTRAINTS = """
DO $check$
BEGIN
    IF (SELECT count(*) FROM role WHERE is_builtin) <> 5
        OR (SELECT source FROM artifact_accessory WHERE artifact_id=32) IS DISTINCT FROM 'local'
    THEN RAISE EXCEPTION 'Missing built-in roles or artifact origin'; END IF;
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_sequence WHERE seqrelid='public.robot_id_seq'::regclass
                   AND seqtypid='bigint'::regtype AND seqmax=9007199254740991)
    THEN RAISE EXCEPTION 'Unexpected robot ID sequence'; END IF;
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_attribute WHERE attrelid='public.role'::regclass
                   AND attname='name' AND format_type(atttypid,atttypmod)='character varying(255)')
    THEN RAISE EXCEPTION 'Unexpected role name type'; END IF;
    BEGIN
        INSERT INTO role(name) VALUES ('GUEST');
        RAISE EXCEPTION 'Expected case-insensitive role conflict';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
    BEGIN
        DELETE FROM role WHERE role_id=2;
        RAISE EXCEPTION 'Expected referenced role protection';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
END;
$check$;
"""


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def verified(files, expected):
    manifest = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in files.items())
    require(hashlib.sha256(manifest.encode()).hexdigest() == expected,
            "Migration file names or content differ from the pinned release")
    return files


def migrations(directory, expected):
    # Use exactly the bytes checked here. Do not reopen file paths during SQL execution.
    files = {}
    for f in sorted(directory.glob("*.up.sql")):
        require(re.fullmatch(r"[0-9]{4}_[a-z0-9_.]+\.up\.sql", f.name)
                and not f.is_symlink() and f.is_file() and f.stat().st_size < 1 << 20,
                "Expected regular migration scripts")
        files[f.name] = f.read_bytes()
    return verified(files, expected)


class Trial:
    def __init__(self, root):
        self.root = root
        self.env = dict(HOME=str(root), LANG="C", PATH=os.environ["PATH"], PGHOST=str(root),
                        PGUSER="trial", PGPORT="5432", PGDATABASE="postgres",
                        PGCONNECT_TIMEOUT="5", PGOPTIONS="-c timezone=UTC -c statement_timeout=30000")
        if "LD_LIBRARY_PATH" in os.environ:
            self.env["LD_LIBRARY_PATH"] = os.environ["LD_LIBRARY_PATH"]

    def run(self, *cmd, data=b""):
        result = subprocess.run(cmd, input=data, capture_output=True, cwd=self.root,
                                timeout=75, env=self.env, check=True)
        return result.stdout.strip()

    def sql(self, text):
        return self.run("psql", "-XwqAt", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose",
                        "-f", "-", data=text.encode())

    @contextmanager
    def cluster(self, name):
        self.run("initdb", "-D", name, "--no-sync", "--no-locale", "--encoding=UTF8", "-U", "trial",
                 "--auth-local=trust", "--auth-host=reject")
        # Private root and socket, no TCP listener. Ignore any inherited libpq
        # service, host, password or connection options from the invoking shell.
        (self.root / name / "postgresql.auto.conf").write_text(
            f"listen_addresses=''\nunix_socket_directories='{self.root}'\nport=5432\n")
        try:
            self.run("pg_ctl", "-D", name, "-l", name + ".log", "-t", "30", "-w", "start")
            require(self.sql("SELECT current_setting('server_version_num')::int / 10000 = 16 "
                             "AND current_setting('listen_addresses')='' AND inet_server_addr() IS NULL;") == b"t",
                    "Expected local PostgreSQL 16 on a Unix socket")
            self.sql("CREATE ROLE schema_reader NOLOGIN;")
            yield
        finally:
            if (self.root / name / "postmaster.pid").exists():
                self.run("pg_ctl", "-D", name, "-t", "30", "-m", "fast", "-w", "stop")

    def apply(self, scripts):
        for filename, data in scripts.items():
            version = int(filename.split("_", 1)[0])
            # Mimic the version ledger maintained by Harbor's migration runner.
            self.sql("TRUNCATE schema_migrations; "
                     f"INSERT INTO schema_migrations(version,dirty) VALUES ({version},true);")
            self.sql("BEGIN;\n" + data.decode() + "\n; UPDATE schema_migrations SET dirty=false; COMMIT;")

    def verify(self, version):
        probe = f"SET LOCAL ROLE schema_reader; SET LOCAL search_path=pg_catalog; {query(version)};"
        require(self.sql(f"BEGIN READ ONLY; {probe} COMMIT;") == b"t",
                f"Schema check failed at version {version}")
        require(self.sql(f"BEGIN; UPDATE schema_migrations SET dirty=true; {probe} ROLLBACK;") == b"f",
                "Dirty migration state accepted")

    def check_preflight(self, version):
        probe = f"SET LOCAL ROLE schema_reader; SET LOCAL search_path=pg_catalog; {query(version)};"
        other = 181 if version == 180 else 180
        drift = f"BEGIN; UPDATE schema_migrations SET version={other}; "
        require(self.sql(drift + query(other) + "; ROLLBACK;") == b"f",
                "Ledger version accepted despite mismatched column types")
        for edit in ("INSERT INTO role(name) VALUES ('GUEST')",
                     "UPDATE project_member SET role=999 WHERE project_id=7"):
            require(self.sql(f"BEGIN; {edit}; {probe} ROLLBACK;") == b"f",
                    "Invalid role state passed migration checks")
        # PostgreSQL accepts this escaped null in json but cannot index it as
        # jsonb. The preflight must reject it before the DDL ever starts.
        edit = r"""UPDATE sbom_report SET report='{"sbom_digest":"\u0000"}'"""
        try:
            self.sql(f"BEGIN; {edit}; {probe} ROLLBACK;")
        except subprocess.CalledProcessError as exc:
            if b"22P05" not in exc.stderr:
                raise
        else:
            raise RuntimeError("Unindexable SBOM passed migration checks")

    def exercise(self, old, new, version):
        with self.cluster("source"):
            self.sql("CREATE TABLE schema_migrations(version bigint PRIMARY KEY, dirty boolean NOT NULL);")
            self.apply(old)
            self.sql(SEED + PROBE_GRANTS)
            self.verify(version)
            if version < 190:
                self.check_preflight(version)
            expected = self.sql(SNAPSHOT)
            self.run("pg_dump", "-w", "-Fc", "-f", "before.dump", "postgres")
            print(f"PASS source schema {version}, seeded data, preflight and backup")
            self.apply(new)
            self.verify(190)
            self.sql(CHECK_CONSTRAINTS)
            require(self.sql(SNAPSHOT) == expected, "Fixture data changed during upgrade")
            print("PASS 2.16.0 schema 190, preserved data, role constraints and accessory origin")

        with self.cluster("recovery"):
            self.run("pg_restore", "-w", "--single-transaction", "-d", "postgres", "before.dump")
            self.verify(version)
            require(self.sql(SNAPSHOT) == expected, "Fixture data changed during recovery")
            if version < 190:
                require(self.sql("SELECT to_regclass('public.idx_sbom_report_sbom_digest') IS NULL;") == b"t",
                        "Restored database unexpectedly contains version 190 objects")
            else:
                self.sql(CHECK_CONSTRAINTS)
            print(f"PASS original dump restored at schema {version} on fresh PostgreSQL 16")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--source", type=Path, help="Optional separate 2.15.x make/migrations/postgresql")
    parser.add_argument("--schema", type=int, choices=(180, 181, 190), help="Run only this starting schema")
    parser.add_argument("--target", type=Path, required=True, help="2.16.0 make/migrations/postgresql")
    args = parser.parse_args()
    require(os.geteuid() != 0, "Run as an unprivileged account")
    os.umask(0o077)
    new = migrations(args.target, TARGET)
    # Exact prefixes of the target history match the two older upstream histories.
    # Keep the original --source command's default of 181 for a separate source.
    versions = [args.schema] if args.schema else ([181] if args.source else [180, 181, 190])
    for version in versions:
        pinned = TARGET if version == 190 else HISTORIES[version]
        if args.source is None:
            old = verified({k: v for k, v in new.items() if int(k[:4]) <= version}, pinned)
        else:
            old = migrations(args.source, pinned)
        require(all(new.get(k) == v for k, v in old.items()), "Source migration history changed")
        with tempfile.TemporaryDirectory(prefix="schema-", dir="/tmp") as folder:
            Trial(Path(folder)).exercise(old, {k: v for k, v in new.items() if k not in old}, version)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as exc:
        sys.exit(f"{exc.cmd[0]} failed. {exc.stderr.decode(errors='replace')[-800:]}")
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        sys.exit(str(exc))
