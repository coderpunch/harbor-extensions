// SPDX-License-Identifier: Apache-2.0

package cpreports

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"

	"github.com/beego/beego/v2/client/orm"
	"github.com/opencontainers/go-digest"

	"github.com/goharbor/harbor/src/controller/artifact"
	liborm "github.com/goharbor/harbor/src/lib/orm"
	"github.com/goharbor/harbor/src/pkg/cppolicy"
)

const assessmentPath = Path + "/assessment"

type selection struct {
	ProjectID    int    `json:"project_id"`
	Organization string `json:"organization"`
	Repository   string `json:"repository"`
	Digest       string `json:"digest"`
}

// A repository name alone is ambiguous across renamed projects. Require
// the immutable artifact identity and recheck membership on every preview.
func parseSelection(raw string, organizations bool) (selection, bool) {
	if len(raw) > 2048 {
		return selection{}, false
	}
	q, err := url.ParseQuery(raw)
	if err != nil {
		return selection{}, false
	}
	for k, v := range q {
		if len(v) != 1 || v[0] == "" {
			return selection{}, false
		}
		switch k {
		case "project", "repository", "digest":
		case "organization":
			if !organizations || !organizationName.MatchString(v[0]) {
				return selection{}, false
			}
		default:
			return selection{}, false
		}
	}
	id, err := strconv.ParseUint(q.Get("project"), 10, 31)
	if err != nil || id == 0 {
		return selection{}, false
	}
	sel := selection{int(id), q.Get("organization"), q.Get("repository"), q.Get("digest")}
	_, _, slash := strings.Cut(sel.Repository, "/")
	_, err = digest.Parse(sel.Digest)
	return sel, slash && err == nil && len(sel.Repository) <= 256
}

func (s *service) lookup(ctx context.Context, sel selection) (int64, error) {
	const query = `SELECT a.id FROM public.artifact a
        JOIN public.project p ON a.project_id=p.project_id
        WHERE p.project_id=$1 AND NOT p.deleted AND a.repository_name=$2 AND a.digest=$3
          AND split_part(a.repository_name,'/',1)=p.name AND a.type='IMAGE'
          AND a.manifest_media_type NOT IN ('application/vnd.oci.image.index.v1+json',
                                         'application/vnd.docker.distribution.manifest.list.v2+json')`
	args := []any{sel.ProjectID, sel.Repository, sel.Digest}
	scope := ""
	if sel.Organization != "" {
		scope = ` AND EXISTS (SELECT 1 FROM public.cp_org_projects_v1 m WHERE
            m.project_id=p.project_id AND m.name=p.name AND m.organization=$4)`
		args = append(args, sel.Organization)
	}
	var id int64
	err := s.db.QueryRowContext(ctx, query+scope, args...).Scan(&id)
	return id, err
}

func (s *service) assessment(ctx context.Context, sel selection) ([]byte, error) {
	id, err := s.lookup(ctx, sel)
	if err != nil {
		return nil, err
	}
	// The extension route is outside Harbor's regular transaction middleware.
	// The scanner controller uses Harbor's DAO context. Prevent writes, even
	// if a stale scanner registration would normally trigger metadata cleanup.
	tx, err := orm.NewOrm().BeginWithCtxAndOpts(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	ctx = liborm.NewContext(ctx, tx)
	art, err := artifact.Ctl.Get(ctx, id, nil)
	if err != nil {
		return nil, err
	}
	if art == nil || art.RepositoryName != sel.Repository || art.Digest != sel.Digest || art.ProjectID != int64(sel.ProjectID) || art.IsImageIndex() {
		return nil, sql.ErrNoRows
	}
	return json.Marshal(struct {
		selection
		cppolicy.Assessment
	}{sel, cppolicy.Assess(ctx, art)})
}
