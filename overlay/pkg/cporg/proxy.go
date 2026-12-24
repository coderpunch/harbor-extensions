// SPDX-License-Identifier: Apache-2.0

package cporg

import (
	"context"
	"database/sql"
	"errors"
	"strconv"

	"github.com/jackc/pgx/v5/pgconn"

	herr "github.com/goharbor/harbor/src/lib/errors"
	"github.com/goharbor/harbor/src/lib/pattern"
	"github.com/goharbor/harbor/src/pkg/project/models"
)

const proxyMarker = "cp_org_proxy_registry_id"

// LocalProxyOnly runs after Harbor has loaded project metadata. Managed
// proxies with pull restrictions must use the ordinary local policy chain.
// Remote and in-memory proxy responses can otherwise skip it, even for a
// previously cached tag. The marker outlives a disabled organization API.
func LocalProxyOnly(p *models.Project) bool {
	id, managed := p.GetMetadata(proxyMarker)
	return p.IsProxy() && managed && (id != strconv.FormatInt(p.RegistryID, 10) ||
		p.ContentTrustCosignEnabled() || p.ContentTrustEnabled() || p.VulPrevented())
}

// NativeError converts only an identified organization trigger violation.
// Never expose SQL, affected identities or details of the owning organization.
func NativeError(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23514" && pg.ConstraintName == "cp_org_guard_v1" {
		return herr.ConflictError(nil).WithMessage("An organization controls this setting. Review the assigned projects and policy in Organizations.")
	}
	return err
}

func proxyCount(o *Organization) int {
	count := 0
	if o != nil {
		for _, p := range o.Projects {
			if p.ProxyRegistryID != nil {
				count++
			}
		}
	}
	return count
}

func attachProxies(ctx context.Context, tx *sql.Tx, o Organization, data string) error {
	n := proxyCount(&o)
	if n == 0 {
		return nil
	}
	// Harbor permits an empty filter. Require a syntactically valid
	// filter before granting organization access, then freeze both fields.
	rows, err := tx.QueryContext(ctx, `
        SELECT coalesce(f.value,''),coalesce(k.value,'') FROM `+projects+`
        JOIN public.registry r ON r.id=p.proxy_registry_id
        LEFT JOIN public.project_metadata f ON f.project_id=p.project_id AND f.name='proxy_cache_filter_pattern'
        LEFT JOIN public.project_metadata k ON k.project_id=p.project_id AND k.name='proxy_cache_filter_kind'
        WHERE p.proxy_registry_id IS NOT NULL AND r.url<>'' AND r.type<>''`, data)
	if err != nil {
		return err
	}
	defer rows.Close()
	valid := 0
	for rows.Next() {
		var filter, kind string
		if err := rows.Scan(&filter, &kind); err != nil {
			return err
		}
		if pattern.ValidateKind(kind) != nil || pattern.ValidateRepositoryFilter(filter, kind) != nil {
			return errProject
		}
		valid++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if valid != n {
		return errProject
	}
	if err := checked(ctx, tx, n, errProject, `
        INSERT INTO public.project_metadata(project_id,name,value)
        SELECT p.project_id,$2,p.proxy_registry_id::text FROM `+projects+`
        WHERE p.proxy_registry_id IS NOT NULL ON CONFLICT(project_id,name) DO NOTHING`, data, proxyMarker); err != nil {
		return err
	}
	return checked(ctx, tx, n, errProject, `
        INSERT INTO public.cp_org_proxies_v1(project_id,registry_id)
        SELECT p.project_id,p.proxy_registry_id FROM `+projects+` WHERE p.proxy_registry_id IS NOT NULL`, data)
}

func detachProxies(ctx context.Context, tx *sql.Tx, o Organization, data string) error {
	n := proxyCount(&o)
	if n == 0 {
		return nil
	}
	if err := checked(ctx, tx, n, errDrift, `
        DELETE FROM public.cp_org_proxies_v1 a USING `+projects+`,public.project h
        WHERE a.project_id=p.project_id AND a.registry_id=p.proxy_registry_id
            AND h.project_id=p.project_id AND h.registry_id=a.registry_id`, data); err != nil {
		return err
	}
	return checked(ctx, tx, n, errDrift, `
        DELETE FROM public.project_metadata m USING `+projects+`
        WHERE m.project_id=p.project_id AND m.name=$2 AND m.value=p.proxy_registry_id::text`, data, proxyMarker)
}
