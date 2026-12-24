// SPDX-License-Identifier: Apache-2.0

package cplinks

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	beego "github.com/beego/beego/v2/server/web/context"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/common/rbac"
	"github.com/goharbor/harbor/src/common/security"
	"github.com/goharbor/harbor/src/controller/artifact"
	"github.com/goharbor/harbor/src/controller/project"
	"github.com/goharbor/harbor/src/controller/repository"
	"github.com/goharbor/harbor/src/controller/tag"
	"github.com/goharbor/harbor/src/lib"
	herrors "github.com/goharbor/harbor/src/lib/errors"
	"github.com/goharbor/harbor/src/pkg/accessory"
	art "github.com/goharbor/harbor/src/pkg/artifact"
	links "github.com/goharbor/harbor/src/pkg/cplinks"
	"github.com/goharbor/harbor/src/pkg/project/models"
	"github.com/goharbor/harbor/src/pkg/registry"
	"github.com/goharbor/harbor/src/pkg/repository/model"
	tagmodel "github.com/goharbor/harbor/src/pkg/tag/model/tag"
	"github.com/goharbor/harbor/src/server/router"
	mocksecurity "github.com/goharbor/harbor/src/testing/common/security"
	mockartifact "github.com/goharbor/harbor/src/testing/controller/artifact"
	mockproject "github.com/goharbor/harbor/src/testing/controller/project"
	mockrepo "github.com/goharbor/harbor/src/testing/controller/repository"
	mocktag "github.com/goharbor/harbor/src/testing/controller/tag"
	mockaccessory "github.com/goharbor/harbor/src/testing/pkg/accessory"
	mockregistry "github.com/goharbor/harbor/src/testing/pkg/registry"
)

func request(t *testing.T, method, path string) *http.Request {
	t.Helper()
	input := beego.NewContext().Input
	input.SetParam(":splat", "demo/pkg/app")
	input.SetParam(":reference", "latest")
	ctx := context.WithValue(t.Context(), router.ContextKeyInput{}, input)
	sec := mocksecurity.NewContext(t)
	sec.On("Name").Return("v2token").Maybe()
	return httptest.NewRequestWithContext(security.NewContext(ctx, sec), method, "/v2/demo/pkg/app/"+path, nil)
}

func TestResolveManifest(t *testing.T) {
	repos := []links.Repository{{Name: "demo/pkg/app", ProjectID: 1}, {Name: "base/pkg/app", ProjectID: 2, Ancestors: []string{"demo"}}, {Name: "other/pkg/app", ProjectID: 3}}
	obj := func(i int) *artifact.Artifact {
		return &artifact.Artifact{Artifact: art.Artifact{
			ID: 8, ProjectID: int64(i + 1), RepositoryName: repos[i].Name, Digest: "sha256:" + strings.Repeat("a", 64),
		}}
	}
	info := lib.ArtifactInfo{ProjectName: "demo", Repository: repos[0].Name, Reference: "latest", Tag: "latest"}
	for _, tc := range []struct {
		name   string
		local  bool
		denied bool
		fault  bool
		method string
		status int
	}{
		{"local wins", true, false, false, "GET", 200},
		{"linked by rank", false, false, false, "GET", 200},
		{"head", false, false, false, "HEAD", 200},
		{"origin policy denied", false, true, false, "GET", 412},
		{"backend failure", false, false, true, "GET", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev, prevProj, prevAcc := artifact.Ctl, project.Ctl, accessory.Mgr
			t.Cleanup(func() { artifact.Ctl = prev; project.Ctl = prevProj; accessory.Mgr = prevAcc })
			ctl := mockartifact.NewController(t)
			artifact.Ctl = ctl
			local := ctl.On("GetByReference", mock.Anything, repos[0].Name, "latest", mock.Anything).Once()
			switch {
			case tc.local:
				local.Return(obj(0), nil)
			case tc.fault:
				local.Return(nil, errors.New("failed to query"))
			default:
				local.Return(nil, herrors.NotFoundError(nil))
				ctl.On("GetByReference", mock.Anything, repos[1].Name, "latest", mock.Anything).Return(obj(1), nil).Once()
			}
			req := request(t, tc.method, "manifests/latest")
			w := httptest.NewRecorder()
			checked := false
			policy := func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					resolved := lib.GetArtifactInfo(r.Context())
					require.Equal(t, "demo", resolved.ProjectName)
					require.Equal(t, repos[1].Name, resolved.Repository)
					require.Equal(t, obj(1).Digest, resolved.Reference)
					sec, _ := security.FromContext(r.Context())
					require.False(t, sec.Can(r.Context(), rbac.ActionScannerPull, rbac.ResourceRepository))
					require.False(t, sec.Can(r.Context(), rbac.ActionPush, rbac.ResourceRepository))
					checked = true
					next.ServeHTTP(w, r)
				})
			}
			if tc.denied {
				// Exercise real Harbor content trust on a project that requires signatures.
				projects := mockproject.NewController(t)
				project.Ctl = projects
				projects.On("GetByName", mock.Anything, "demo").Return(&models.Project{
					ProjectID: 1, Metadata: map[string]string{models.ProMetaEnableContentTrustCosign: "true"},
				}, nil).Once()
				ctl.On("GetByReference", mock.Anything, repos[1].Name, obj(1).Digest, mock.Anything).Return(obj(1), nil).Once()
				mgr := mockaccessory.NewManager(t)
				accessory.Mgr = mgr
				mgr.On("List", mock.Anything, mock.Anything).Return(nil, nil).Once()
				policy = originPolicy
			}
			called := false
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
				if tc.local {
					require.Same(t, req, r)
					return
				}
				require.True(t, checked)
				require.Equal(t, "base", lib.GetArtifactInfo(r.Context()).ProjectName)
				require.Equal(t, "demo", links.Origin(r.Context()))
				require.Equal(t, repos[1].Name, router.Param(r.Context(), ":splat"))
				require.Equal(t, obj(1).Digest, router.Param(r.Context(), ":reference"))
				require.Equal(t, "/v2/base/pkg/app/manifests/"+obj(1).Digest, r.URL.Path)
				w.WriteHeader(200)
			})
			err := resolve(w, req, info, repos, next, policy)
			require.Equal(t, tc.status == 200, called)
			if tc.fault {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.status, w.Code)
		})
	}
}

func TestMergedTagList(t *testing.T) {
	prev, prevTag := repository.Ctl, tag.Ctl
	t.Cleanup(func() { repository.Ctl = prev; tag.Ctl = prevTag })
	ctl := mockrepo.NewController(t)
	tags := &mocktag.FakeController{}
	repository.Ctl = ctl
	tag.Ctl = tags
	repos := []links.Repository{{Name: "demo/pkg/app", ProjectID: 1}, {Name: "shared/pkg/app", ProjectID: 2}}
	for i, repo := range repos {
		ctl.On("GetByName", mock.Anything, repo.Name).Return(&model.RepoRecord{Name: repo.Name, ProjectID: repo.ProjectID, RepositoryID: int64(i + 1)}, nil).Once()
		tags.On("List").Return([]*tag.Tag{
			{Tag: tagmodel.Tag{Name: "dup"}}, {Tag: tagmodel.Tag{Name: []string{"main", "beta"}[i]}},
		}, nil).Once()
	}
	w := httptest.NewRecorder()
	req := request(t, "GET", "tags/list?n=2")
	err := listTags(w, req, repos, nil)
	require.NoError(t, err)
	require.JSONEq(t, `{"name":"demo/pkg/app","tags":["beta","dup"]}`, w.Body.String())
	require.Contains(t, w.Header().Get("Link"), "last=dup")
}

// A project can be deleted and its name reused between grant resolution and
// the controllers' name-based lookups. Never serve data or continue on mismatch.
func TestRecreatedProjectDuringLookup(t *testing.T) {
	repos := []links.Repository{
		{Name: "demo/pkg/app", ProjectID: 1},
		{Name: "base/pkg/app", ProjectID: 2, Ancestors: []string{"demo"}},
		{Name: "other/pkg/app", ProjectID: 3},
	}
	info := lib.ArtifactInfo{ProjectName: "demo", Repository: repos[0].Name, Reference: "latest"}
	for i, repo := range repos[:2] {
		t.Run(repo.Name, func(t *testing.T) {
			prevArt, prevRepo := artifact.Ctl, repository.Ctl
			t.Cleanup(func() { artifact.Ctl = prevArt; repository.Ctl = prevRepo })
			arts, records := mockartifact.NewController(t), mockrepo.NewController(t)
			artifact.Ctl, repository.Ctl = arts, records
			if i == 1 {
				arts.On("GetByReference", mock.Anything, repos[0].Name, "latest", mock.Anything).Return(nil, herrors.NotFoundError(nil)).Once()
				records.On("GetByName", mock.Anything, repos[0].Name).Return(nil, herrors.NotFoundError(nil)).Once()
			}
			arts.On("GetByReference", mock.Anything, repo.Name, "latest", mock.Anything).Return(&artifact.Artifact{Artifact: art.Artifact{
				RepositoryName: repo.Name, ProjectID: 99, Digest: "sha256:" + strings.Repeat("a", 64),
			}}, nil).Once()
			records.On("GetByName", mock.Anything, repo.Name).Return(&model.RepoRecord{Name: repo.Name, ProjectID: 99, RepositoryID: 88}, nil).Once()
			w := httptest.NewRecorder()
			next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("forwarded to re-created project") })
			require.ErrorContains(t, resolve(w, request(t, "GET", "manifests/latest"), info, repos, next, originPolicy), "unexpected artifact")
			require.ErrorContains(t, listTags(w, request(t, "GET", "tags/list"), repos, next), "unexpected repository")
			require.Empty(t, w.Body.String())
		})
	}
}

func TestLinkedBlobProjectMismatch(t *testing.T) {
	prevRepo, prevStore := repository.Ctl, registry.Cli
	t.Cleanup(func() { repository.Ctl = prevRepo; registry.Cli = prevStore })
	records := mockrepo.NewController(t)
	store := mockregistry.NewClient(t)
	repository.Ctl, registry.Cli = records, store
	repo := links.Repository{Name: "base/pkg/app", ProjectID: 2, Ancestors: []string{"demo"}}
	digest := "sha256:" + strings.Repeat("a", 64)
	store.On("BlobExist", repo.Name, digest).Return(true, nil).Once()
	records.On("GetByName", mock.Anything, repo.Name).Return(&model.RepoRecord{Name: repo.Name, ProjectID: 99, RepositoryID: 4}, nil).Once()
	got, _, err := lookup(t.Context(), "blobs", repo, lib.ArtifactInfo{Digest: digest})
	require.ErrorContains(t, err, "unexpected blob repository")
	require.Empty(t, got)
}
