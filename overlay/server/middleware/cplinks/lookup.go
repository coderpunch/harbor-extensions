// SPDX-License-Identifier: Apache-2.0

// Package cplinks resolves linked reads only after Harbor authorizes the
// original repository. Writes and ordinary registry scopes are unchanged.
package cplinks

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"

	beego "github.com/beego/beego/v2/server/web/context"
	"github.com/docker/distribution/reference"
	"github.com/opencontainers/go-digest"

	"github.com/goharbor/harbor/src/common/rbac"
	"github.com/goharbor/harbor/src/common/security"
	"github.com/goharbor/harbor/src/controller/artifact"
	"github.com/goharbor/harbor/src/controller/repository"
	"github.com/goharbor/harbor/src/controller/tag"
	"github.com/goharbor/harbor/src/lib"
	herrors "github.com/goharbor/harbor/src/lib/errors"
	"github.com/goharbor/harbor/src/lib/q"
	links "github.com/goharbor/harbor/src/pkg/cplinks"
	"github.com/goharbor/harbor/src/pkg/permission/types"
	"github.com/goharbor/harbor/src/pkg/registry"
	"github.com/goharbor/harbor/src/server/middleware/contenttrust"
	"github.com/goharbor/harbor/src/server/middleware/vulnerable"
	"github.com/goharbor/harbor/src/server/registry/util"
	"github.com/goharbor/harbor/src/server/router"
)

var tagRef = regexp.MustCompile("^" + reference.TagRegexp.String() + "$")

func Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if !links.Enabled() {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				next.ServeHTTP(w, r)
				return
			}
			info := lib.GetArtifactInfo(r.Context())
			repos, err := links.Repositories(r.Context(), info.Repository)
			if err == nil && len(repos) < 2 {
				next.ServeHTTP(w, r)
				return
			}
			if err == nil {
				err = resolve(w, r, info, repos, next, originPolicy)
			}
			if err != nil {
				// Keep private repository names and lookup failures out of client errors.
				http.Error(w, "linked project lookup unavailable", http.StatusServiceUnavailable)
			}
		})
	}
}

func originPolicy(next http.Handler) http.Handler {
	return contenttrust.ContentTrust()(vulnerable.Middleware()(next))
}

func resolve(w http.ResponseWriter, r *http.Request, info lib.ArtifactInfo, repos []links.Repository,
	next http.Handler, checkOrigin func(http.Handler) http.Handler) error {
	ctx := r.Context()
	input, ok := ctx.Value(router.ContextKeyInput{}).(*beego.BeegoInput)
	if !ok || input.Param(":splat") != info.Repository {
		next.ServeHTTP(w, r)
		return nil
	}
	prefix := "/v2/" + info.Repository + "/"
	var kind string
	switch {
	case r.URL.Path == prefix+"tags/list" && r.Method == http.MethodGet:
		return listTags(w, r, repos, next)
	case r.URL.Path == prefix+"blobs/"+info.Digest && digest.Digest(info.Digest).Validate() == nil && input.Param(":digest") == info.Digest:
		kind = "blobs"
	case r.URL.Path == prefix+"manifests/"+info.Reference && input.Param(":reference") == info.Reference && (tagRef.MatchString(info.Reference) || digest.Digest(info.Reference).Validate() == nil):
		kind = "manifests"
	case r.URL.Path == prefix+"referrers/"+info.Reference && input.Param(":reference") == info.Reference && digest.Digest(info.Reference).Validate() == nil && r.Method == http.MethodGet:
		kind = "referrers"
	default:
		next.ServeHTTP(w, r)
		return nil
	}

	for i, repo := range repos {
		d, err := lookup(ctx, kind, repo, info)
		if err != nil {
			return err
		}
		if d == "" {
			continue
		}
		if i == 0 {
			break
		}
		// Pin the resolved manifest before either policy runs. Only an actual miss
		// can reach the next project, never a failed policy, DB or registry check.
		child, _, _ := strings.Cut(repo.Name, "/")
		sec, ok := security.FromContext(ctx)
		if !ok {
			return errors.New("missing security context")
		}
		ctx = security.NewContext(links.WithOrigin(ctx, info.ProjectName), reader{sec})
		info.Repository = repo.Name
		info.Digest = d
		info.Tag = ""
		input.SetParam(":splat", repo.Name)
		if kind != "blobs" {
			info.Reference = d
			input.SetParam(":reference", d)
		}
		req := r.Clone(ctx)
		req.URL.Path = "/v2/" + repo.Name + "/" + kind + "/" + d
		req.URL.RawPath = ""
		req.RequestURI = req.URL.RequestURI()
		// Native manifest checks below resolve project policy by ProjectName and
		// artifact data by Repository/Reference. Run them first for the origin,
		// then let the ordinary route enforce policy again for the destination.
		forward := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			dest := info
			dest.ProjectName = child
			next.ServeHTTP(w, req.WithContext(lib.WithArtifactInfo(req.Context(), dest)))
		})
		if kind == "manifests" {
			checkOrigin(forward).ServeHTTP(w, req.WithContext(lib.WithArtifactInfo(ctx, info)))
		} else {
			forward.ServeHTTP(w, req)
		}
		return nil
	}
	next.ServeHTTP(w, r)
	return nil
}

// A linked read must not inherit scanner or push-capable signer exemptions.
type reader struct{ security.Context }

func (s reader) Can(ctx context.Context, action types.Action, resource types.Resource) bool {
	return action == rbac.ActionPull && s.Context.Can(ctx, action, resource)
}

// An empty digest denotes a definitive miss.
func lookup(ctx context.Context, kind string, repo links.Repository, info lib.ArtifactInfo) (string, error) {
	if kind == "blobs" {
		exists, err := registry.Cli.BlobExist(repo.Name, info.Digest)
		if err != nil || !exists {
			return "", err
		}
		return info.Digest, nil
	}
	art, err := artifact.Ctl.GetByReference(ctx, repo.Name, info.Reference, nil)
	if herrors.IsNotFoundErr(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if art == nil || art.RepositoryName != repo.Name || art.ProjectID != repo.ProjectID ||
		digest.Digest(art.Digest).Validate() != nil || (info.Digest != "" && info.Digest != art.Digest) {
		return "", errors.New("unexpected artifact")
	}
	return art.Digest, nil
}

func listTags(w http.ResponseWriter, r *http.Request, repos []links.Repository, next http.Handler) error {
	ctx := r.Context()
	var names []string
	found := false
	for _, repo := range repos {
		record, err := repository.Ctl.GetByName(ctx, repo.Name)
		if herrors.IsNotFoundErr(err) {
			continue
		}
		if err != nil {
			return err
		}
		if record == nil || record.ProjectID != repo.ProjectID || record.Name != repo.Name {
			return errors.New("unexpected repository")
		}
		found = true
		tags, err := tag.Ctl.List(ctx, q.New(q.KeyWords{"RepositoryID": record.RepositoryID}), nil)
		if err != nil {
			return err
		}
		for _, t := range tags {
			names = append(names, t.Name)
		}
	}
	if !found {
		next.ServeHTTP(w, r)
		return nil
	}
	// Use Harbor's normal de-duplication, ordering and pagination after merging.
	util.SendListTagsResponse(w, r, names)
	return nil
}
