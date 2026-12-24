// SPDX-License-Identifier: Apache-2.0

// Package cplinks resolves linked reads only after Harbor authorizes the
// original repository. Writes and ordinary registry scopes are unchanged.
package cplinks

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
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
	libhttp "github.com/goharbor/harbor/src/lib/http"
	"github.com/goharbor/harbor/src/lib/q"
	links "github.com/goharbor/harbor/src/pkg/cplinks"
	"github.com/goharbor/harbor/src/pkg/cppolicy"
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

// LocalOnly bypasses remote fetch middleware for linked hits. The linked
// resolver checks the proxy project filter before any local content lookup.
// Direct pulls continue to use Harbor's ordinary upstream behavior.
func LocalOnly(remote func(http.Handler) http.Handler) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		proxy := remote(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if links.Origin(r.Context()) != "" {
				next.ServeHTTP(w, r)
				return
			}
			proxy.ServeHTTP(w, r)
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
		d, art, err := lookup(ctx, kind, repo, info)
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
		if len(repo.Ancestors) == 0 || repo.Ancestors[0] != info.ProjectName {
			return errors.New("missing linked project path")
		}
		ctx = security.NewContext(links.WithOrigin(ctx, repo.Ancestors...), reader{sec})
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
		// Harbor enforces the destination's native policies in the ordinary
		// route. Replay them for each ancestor against this same pinned artifact.
		info.ProjectName = child
		dest := req.WithContext(lib.WithArtifactInfo(ctx, info))
		if kind != "manifests" {
			next.ServeHTTP(w, dest)
			return nil
		}
		var forward http.Handler = next
		for index, name := range slices.Backward(repo.Ancestors) {
			downstream := forward
			forward = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				policyInfo := info
				policyInfo.ProjectName = name
				policyRequest := r.WithContext(lib.WithArtifactInfo(r.Context(), policyInfo))
				// The registry handler checks both endpoints. Enforce additional
				// scan rules at intermediate projects before proceeding.
				if index > 0 && cppolicy.Restricted(name) {
					if err := cppolicy.Check(policyRequest, repo.Name, name, art); err != nil {
						libhttp.SendError(w, err)
						return
					}
				}
				checkOrigin(http.HandlerFunc(func(w http.ResponseWriter, checked *http.Request) {
					downstream.ServeHTTP(w, checked.WithContext(lib.WithArtifactInfo(checked.Context(), info)))
				})).ServeHTTP(w, policyRequest)
			})
		}
		forward.ServeHTTP(w, dest)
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
func lookup(ctx context.Context, kind string, repo links.Repository, info lib.ArtifactInfo) (string, *artifact.Artifact, error) {
	if kind == "blobs" {
		exists, err := registry.Cli.BlobExist(repo.Name, info.Digest)
		if err != nil || !exists {
			return "", nil, err
		}
		// Distribution identifies a blob by path and digest alone. Confirm a
		// linked hit still belongs to the same numeric project in Harbor.
		if len(repo.Ancestors) > 0 {
			record, err := repository.Ctl.GetByName(ctx, repo.Name)
			if err != nil {
				return "", nil, err
			}
			if record == nil || record.ProjectID != repo.ProjectID || record.Name != repo.Name {
				return "", nil, errors.New("unexpected blob repository")
			}
		}
		return info.Digest, nil, nil
	}
	art, err := artifact.Ctl.GetByReference(ctx, repo.Name, info.Reference, nil)
	if herrors.IsNotFoundErr(err) {
		return "", nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	if art == nil || art.RepositoryName != repo.Name || art.ProjectID != repo.ProjectID ||
		digest.Digest(art.Digest).Validate() != nil || (info.Digest != "" && info.Digest != art.Digest) {
		return "", nil, errors.New("unexpected artifact")
	}
	return art.Digest, art, nil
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
