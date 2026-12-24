// SPDX-License-Identifier: Apache-2.0

package cplinks

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/controller/artifact"
	"github.com/goharbor/harbor/src/controller/scan"
	"github.com/goharbor/harbor/src/lib"
	herrors "github.com/goharbor/harbor/src/lib/errors"
	"github.com/goharbor/harbor/src/pkg/accessory"
	art "github.com/goharbor/harbor/src/pkg/artifact"
	links "github.com/goharbor/harbor/src/pkg/cplinks"
	mockartifact "github.com/goharbor/harbor/src/testing/controller/artifact"
	mockscan "github.com/goharbor/harbor/src/testing/controller/scan"
	mockaccessory "github.com/goharbor/harbor/src/testing/pkg/accessory"
)

func TestIntermediatePolicy(t *testing.T) {
	if os.Getenv("CP_LINKS_POLICY_CHILD") == "" {
		path := t.TempDir() + "/policy.json"
		require.NoError(t, os.WriteFile(path, []byte(`{"projects":[{"project":"protected","max_scan_age":"24h","deny_at":"High"}]}`), 0600))
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestIntermediatePolicy$")
		cmd.Env = append(os.Environ(), "HARBOR_PULL_POLICY_CONFIG="+path, "CP_LINKS_POLICY_CHILD=1")
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		require.NoError(t, cmd.Run())
		return
	}
	scans := mockscan.NewController(t)
	scan.DefaultController = scans
	scans.On("GetReport", mock.Anything, mock.Anything, mock.Anything).Return(nil, nil).Twice()
	mgr := mockaccessory.NewManager(t)
	accessory.Mgr = mgr
	mgr.On("List", mock.Anything, mock.Anything).Return(nil, nil).Once()
	for _, tc := range []struct {
		middle string
		status int
		path   []string
	}{
		{"protected", 412, []string{"demo"}},
		{"unsigned", 412, []string{"demo", "unsigned"}},
		{"approved", 200, []string{"demo", "approved", "cache"}},
	} {
		t.Run(tc.middle, func(t *testing.T) {
			repos := []links.Repository{
				{Name: "demo/pkg/app", ProjectID: 1},
				{Name: tc.middle + "/pkg/app", ProjectID: 2, Ancestors: []string{"demo"}},
				{Name: "cache/pkg/app", ProjectID: 3, Ancestors: []string{"demo", tc.middle}},
			}
			ctl := mockartifact.NewController(t)
			artifact.Ctl = ctl
			for _, repo := range repos[:2] {
				ctl.On("GetByReference", mock.Anything, repo.Name, "latest", mock.Anything).Return(nil, herrors.NotFoundError(nil)).Once()
			}
			a := &artifact.Artifact{Artifact: art.Artifact{ID: 7, ProjectID: 3, RepositoryName: repos[2].Name, Digest: "sha256:" + strings.Repeat("e", 64)}}
			ctl.On("GetByReference", mock.Anything, repos[2].Name, "latest", mock.Anything).Return(a, nil).Once()
			var path []string
			policy := func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					current := lib.GetArtifactInfo(r.Context())
					path = append(path, current.ProjectName)
					require.Equal(t, a.Digest, current.Reference)
					require.Equal(t, a.RepositoryName, current.Repository)
					if current.ProjectName == "unsigned" {
						w.WriteHeader(412)
						return
					}
					next.ServeHTTP(w, r)
				})
			}
			proxy := LocalOnly(func(http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(502) })
			})
			next := proxy(policy(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })))
			w := httptest.NewRecorder()
			req := request(t, "HEAD", "manifests/latest")
			info := lib.ArtifactInfo{ProjectName: "demo", Repository: repos[0].Name, Reference: "latest"}
			require.NoError(t, resolve(w, req, info, repos, next, policy))
			require.Equal(t, tc.status, w.Code)
			require.Equal(t, tc.path, path)
			direct := httptest.NewRecorder()
			next.ServeHTTP(direct, req)
			require.Equal(t, 502, direct.Code)
		})
	}
}
