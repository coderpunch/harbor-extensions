// SPDX-License-Identifier: Apache-2.0

package cpreports

// The report uses Harbor's PostgreSQL schema. Keep the versioned scanner MIME
// types and the task lookup in step with controller/scan and pkg/task/dao.
// The scope is a hardcoded fragment so installations without cporg need no
// cporg tables. Never interpolate request data into a query.
func query(f filter) string {
	scope := "AND $2::text = ''"
	if f.organization != "" {
		scope = `AND EXISTS (
            SELECT 1 FROM public.cp_org_projects_v1 m
            WHERE m.project_id = p.project_id AND m.name = p.name AND m.organization = $2
        )`
	}
	base := `WITH projects AS (
        SELECT p.project_id, p.name,
            coalesce(bool_or(lower(m.value) IN ('true','1')) FILTER (WHERE m.name='auto_scan'),false) AS auto_scan,
            coalesce(bool_or(lower(m.value) IN ('true','1')) FILTER (WHERE m.name='prevent_vul'),false) AS prevent_vulnerable,
            NOT coalesce(bool_or(lower(m.value) IN ('true','1')) FILTER (WHERE m.name='public'),false) AS private,
            coalesce(max(s.uuid),(SELECT uuid FROM scanner_registration WHERE is_default ORDER BY id LIMIT 1)) AS scanner
        FROM project p
        LEFT JOIN project_metadata m ON m.project_id = p.project_id
        LEFT JOIN scanner_registration s ON m.name='projectScanner' AND m.value = s.uuid
        WHERE NOT p.deleted AND ($1::int=0 OR p.project_id=$1) ` + scope + `
        GROUP BY p.project_id, p.name
        ORDER BY p.project_id LIMIT 2001
    ), images AS (
        SELECT a.id, p.project_id, p.name AS project, a.repository_name AS repository,
               a.digest, p.scanner, result.uuid, result.scanned_at, result.mime_type, result.scan_generated_at,
               CASE
                 WHEN result.uuid IS NULL THEN 'missing'
                 WHEN result.status IN ('Running','Scheduled','Pending') THEN 'pending'
                 WHEN result.status='Success' AND result.scanned_at <= $3::timestamptz
                      AND (result.severity IS NOT NULL OR result.clean_empty_summary)
                      AND (result.critical_cnt IS NULL OR result.critical_cnt=risk.critical)
                      AND (result.high_cnt IS NULL OR result.high_cnt=risk.high)
                      AND (result.severity IS DISTINCT FROM 'critical' OR risk.critical>0)
                      AND (result.severity IS DISTINCT FROM 'high' OR risk.high>0) THEN
                   CASE WHEN result.scanned_at < $3::timestamptz - $4::int * interval '1 hour'
                        THEN 'stale' ELSE 'fresh' END
                 ELSE 'failed'
               END AS status
        FROM projects p JOIN artifact a ON a.project_id=p.project_id
        LEFT JOIN LATERAL (
            SELECT s.uuid, s.mime_type, s.report->>'generated_at' AS scan_generated_at, t.status, t.end_time AT TIME ZONE 'UTC' AS scanned_at,
                   nullif(lower(trim(s.report->>'severity')),'') AS severity, s.critical_cnt, s.high_cnt,
                   -- Trivy can explicitly report an empty severity for a clean image.
                   -- Harbor stores an empty array even for vulnerable images, so
                   -- also require every persisted counter and no linked findings.
                   (s.report->>'severity'='' AND s.report->'scanner'->>'name'='Trivy'
                    AND nullif(s.report->>'generated_at','') IS NOT NULL
                    AND (s.report->'vulnerabilities')::jsonb='[]'::jsonb
                    AND s.critical_cnt=0 AND s.high_cnt=0 AND s.medium_cnt=0 AND s.low_cnt=0
                    AND s.none_cnt=0 AND s.unknown_cnt=0 AND s.fixable_cnt=0
                    AND NOT EXISTS (SELECT 1 FROM report_vulnerability_record r WHERE r.report_uuid=s.uuid)
                   ) AS clean_empty_summary
            FROM scan_report s
            LEFT JOIN LATERAL (
                SELECT id,status,end_time FROM task
                WHERE extra_attrs::jsonb->'report_uuids' @> to_jsonb(s.uuid::text)
                ORDER BY id DESC LIMIT 1
            ) t ON true
            WHERE s.digest=a.digest AND s.registration_uuid=p.scanner AND s.mime_type IN (
                'application/vnd.security.vulnerability.report; version=1.1',
                'application/vnd.scanner.adapter.vuln.report.harbor+json; version=1.0')
            -- Match cppolicy's native-first selection even if the generic task is newer.
            ORDER BY (s.mime_type LIKE '%version=1.0') DESC, t.id DESC NULLS LAST, s.id DESC
            LIMIT 1
        ) result ON true
        -- Validate only the selected report, before the user's severity filter.
        -- Older reports may lack counters, but a high or critical summary
        -- still requires at least one finding of that severity from this scanner.
        LEFT JOIN LATERAL (
            SELECT count(*) FILTER (WHERE lower(v.severity)='critical') AS critical,
                   count(*) FILTER (WHERE lower(v.severity)='high') AS high
            FROM report_vulnerability_record link
            JOIN vulnerability_record v ON v.id=link.vuln_record_id
            WHERE result.status='Success' AND link.report_uuid=result.uuid AND v.registration_uuid=p.scanner
        ) risk ON true
        WHERE a.type='IMAGE' AND a.manifest_media_type NOT IN (
            'application/vnd.oci.image.index.v1+json',
            'application/vnd.docker.distribution.manifest.list.v2+json')
    ), findings AS (
        SELECT a.id AS image_id, v.id AS record_id,
               CASE WHEN lower(v.severity) IN ('critical','high','medium','low','none')
                    THEN lower(v.severity) ELSE 'unknown' END AS severity,
               length(trim(v.fixed_version))>0 AS fixable
        FROM images a
        JOIN report_vulnerability_record r ON r.report_uuid=a.uuid
        JOIN vulnerability_record v ON v.id=r.vuln_record_id AND v.registration_uuid=a.scanner
        WHERE a.status IN ('fresh','stale')
    )`
	if f.export && !f.coverage {
		return base + findingsSQL
	}
	if f.coverage {
		return base + countsSQL + coverageSQL
	}
	return base + countsSQL + projectsSQL + " UNION ALL " + findingsSQL
}

// Group on the artifact before rolling up to the project. A clean scan has no
// vulnerability rows and must still contribute one artifact to the coverage.
const countsSQL = `, counts AS (
    SELECT a.id, a.project_id, a.status,
        a.status='fresh' AND count(*) FILTER (WHERE f.severity IN ('critical','high'))=0 AS passing,
        count(*) FILTER (WHERE f.severity='critical') AS critical,
        count(*) FILTER (WHERE f.severity='high') AS high,
        count(*) FILTER (WHERE f.severity='medium') AS medium,
        count(*) FILTER (WHERE f.severity='low') AS low,
        count(*) FILTER (WHERE f.severity='unknown') AS unknown,
        count(*) FILTER (WHERE f.severity='none') AS none,
        count(*) FILTER (WHERE f.fixable) AS fixable
    FROM images a LEFT JOIN findings f ON f.image_id=a.id
    GROUP BY a.id,a.project_id,a.status
)`

const projectsSQL = `
SELECT 'project', row_to_json(p) FROM (
    SELECT p.project_id AS id,p.name,p.auto_scan,p.prevent_vulnerable,p.private,
        count(c.id) AS artifacts,
        count(*) FILTER (WHERE c.status IN ('fresh','stale')) AS scanned,
        count(*) FILTER (WHERE c.status='stale') AS stale,
        count(*) FILTER (WHERE c.status='missing') AS missing,
        count(*) FILTER (WHERE c.status='pending') AS pending,
        count(*) FILTER (WHERE c.status='failed') AS failed,
        count(*) FILTER (WHERE c.passing) AS passing,
        coalesce(sum(c.critical),0) AS critical, coalesce(sum(c.high),0) AS high,
        coalesce(sum(c.medium),0) AS medium, coalesce(sum(c.low),0) AS low,
        coalesce(sum(c.unknown),0) AS unknown, coalesce(sum(c.none),0) AS none,
        coalesce(sum(c.fixable),0) AS fixable
    FROM projects p LEFT JOIN counts c ON p.project_id=c.project_id
    GROUP BY p.project_id,p.name,p.auto_scan,p.prevent_vulnerable,p.private
    ORDER BY p.name,p.project_id
) p`

// Check the project ceiling on exports too. A result from only the first
// projects in the scope would misrepresent registry-wide coverage.
const scopeCheck = `
SELECT 'overflow',NULL::json WHERE (SELECT count(*) FROM projects)>2000
UNION ALL `

const coverageSQL = scopeCheck + `
SELECT 'coverage',row_to_json(c) FROM (
    SELECT a.project_id,a.project,a.repository,a.digest,c.status,
        CASE WHEN c.status IN ('fresh','stale') THEN a.scanned_at END AS scanned_at,
        c.passing,c.critical,c.high,c.medium,c.low,c.unknown,c.none,c.fixable,
        a.scanner AS scanner_uuid,a.uuid AS report_uuid,a.mime_type,a.scan_generated_at,
        $3::timestamptz AS observed_at,$2::text AS organization
    FROM images a JOIN counts c ON c.id=a.id
    ORDER BY a.id LIMIT 10001
) c`

const findingsSQL = scopeCheck + `
SELECT 'finding', CASE WHEN octet_length(f.cve)+octet_length(f.package)+octet_length(f.version)
    +octet_length(f.fixed_version) <= 65536 THEN row_to_json(f) END FROM (
    SELECT a.project_id,a.project,a.repository,a.digest,v.cve_id AS cve,
        v.package,v.package_version AS version,coalesce(v.fixed_version,'') AS fixed_version,
        f.severity,a.scanned_at,
        a.scanner AS scanner_uuid,a.uuid AS report_uuid,a.mime_type,a.scan_generated_at,
        $3::timestamptz AS observed_at,$2::text AS organization
    FROM findings f JOIN images a ON a.id=f.image_id JOIN vulnerability_record v ON v.id=f.record_id
    WHERE $5::text='' OR f.severity=$5
    ORDER BY CASE f.severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3
        WHEN 'low' THEN 4 WHEN 'unknown' THEN 5 ELSE 6 END, f.image_id, f.record_id
    LIMIT $6 OFFSET $7
) f`
