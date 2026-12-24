"""Read-only preflight and postconditions for the narrowly supported Harbor migration."""


def query(expected_version):
    """Return one SELECT for the probe user. Any SQL failure stops the operation."""
    if type(expected_version) is not int or expected_version not in (180, 181, 190):
        raise ValueError("Unsupported Harbor schema")
    size = "integer" if expected_version == 180 else "bigint"
    common = f"""
        SELECT (SELECT count(*) = 1 AND bool_and(version = {expected_version} AND dirty IS FALSE)
                FROM public.schema_migrations)
        AND EXISTS (SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid = 'public.registry'::regclass
            AND NOT attisdropped AND attname = 'ca_certificate' AND atttypid = 'text'::regtype)
        AND (SELECT count(*) = 3 FROM pg_catalog.pg_attribute
            WHERE atttypid = '{size}'::regtype AND NOT attisdropped
            AND (attrelid,attname) IN (('public.p2p_preheat_instance'::regclass,'setup_timestamp'),
                ('public.task'::regclass,'status_revision'),('public.schedule'::regclass,'revision')))
        AND NOT EXISTS (SELECT 1 FROM public.role GROUP BY lower(name) HAVING count(*) > 1)
        AND NOT EXISTS (
            SELECT 1 FROM public.project_member m LEFT JOIN public.role r ON m.role = r.role_id
            WHERE m.role IS NOT NULL AND r.role_id IS NULL)
        AND (SELECT count(report::jsonb) = count(report) FROM public.sbom_report)
    """
    if expected_version in (180, 181):
        return common + """
            AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint WHERE conname = 'fk_project_member_role')
            AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_index
                WHERE indexrelid = to_regclass('public.idx_sbom_report_sbom_digest'))
        """
    return common + """
        AND EXISTS (SELECT 1 FROM pg_catalog.pg_constraint WHERE conname = 'fk_project_member_role'
            AND conrelid = 'public.project_member'::regclass AND confrelid = 'public.role'::regclass
            AND contype = 'f' AND convalidated AND confdeltype = 'r')
        AND EXISTS (SELECT 1 FROM pg_catalog.pg_index WHERE indisunique AND indisvalid
            AND indrelid = 'public.role'::regclass AND indexrelid = 'public.uq_role_name'::regclass)
        AND EXISTS (SELECT 1 FROM pg_catalog.pg_index WHERE indisvalid
            AND indrelid = 'public.sbom_report'::regclass
            AND indexrelid = 'public.idx_sbom_report_sbom_digest'::regclass)
        AND (SELECT count(*) = 5 FROM public.role WHERE is_builtin AND name IN
            ('projectAdmin', 'developer', 'guest', 'maintainer', 'limitedGuest'))
        AND (SELECT count(*) = 3 FROM pg_catalog.pg_attribute
            WHERE atttypid = 'bigint'::regtype AND NOT attisdropped
            AND (attrelid,attname) IN (('public.robot'::regclass,'id'),
                ('public.robot'::regclass,'creator_ref'),('public.role_permission'::regclass,'role_id')))
        AND EXISTS (SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid = 'public.registry'::regclass
            AND NOT attisdropped AND attname = 'access_key'
            AND format_type(atttypid,atttypmod) = 'character varying(4096)')
        AND EXISTS (SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid = 'public.artifact_accessory'::regclass
            AND NOT attisdropped AND attname = 'source'
            AND format_type(atttypid,atttypmod) = 'character varying(50)')
    """
