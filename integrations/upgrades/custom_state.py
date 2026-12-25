"""Read-only cross-version invariants for the reviewed cp.12 database."""
TABLES = ("cp_features_v1", "cp_feature_changes_v1", "cp_org_changes_v1",
          "cp_orgs_v1", "cp_org_members_v1", "cp_org_projects_v1", "cp_org_policy_v1")


def fingerprint_query(management):
    # Hash ordered row digests inside PostgreSQL. Do not return individual records
    # or require access to robot secret columns. Exclude mutable usage timestamps.
    relations = ["SELECT id, name, disabled FROM public.robot",
                 "SELECT id, repository_id, digest FROM public.artifact",
                 "SELECT id, repository_id, artifact_id, name FROM public.tag"]
    if management:
        relations.extend("SELECT * FROM public." + name for name in TABLES)
        guards = ["(SELECT count(*) = 1 FROM public.cp_features_v1 WHERE singleton AND revision > 0)"]
    else:
        # A default HA profile cannot safely take over a managed installation.
        guards = [f"to_regclass('public.{name}') IS NULL" for name in TABLES]
    sums = []
    for query in relations:
        sums.append("""(SELECT encode(sha256(coalesce(string_agg(h, ''::bytea ORDER BY h),
                          ''::bytea)), 'hex')
            FROM (SELECT sha256(convert_to(to_jsonb(row_data)::text, 'UTF8')) AS h
                  FROM (""" + query + """) AS row_data) AS entries)""")
    return ("SELECT CASE WHEN " + " AND ".join(guards)
            + " THEN encode(sha256(convert_to(" + " || ".join(sums) + ", 'UTF8')), 'hex') END")
