// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	beego "github.com/beego/beego/v2/server/web/context"
	"github.com/goharbor/harbor/src/controller/artifact"
	"github.com/goharbor/harbor/src/controller/scan"
	"github.com/goharbor/harbor/src/pkg/accessory"
	"github.com/goharbor/harbor/src/pkg/accessory/model"
	"github.com/goharbor/harbor/src/pkg/cplinks"
	"github.com/goharbor/harbor/src/pkg/cppolicy"
	"github.com/goharbor/harbor/src/server/router"
	artmock "github.com/goharbor/harbor/src/testing/controller/artifact"
	scanmock "github.com/goharbor/harbor/src/testing/controller/scan"
	"github.com/goharbor/harbor/src/testing/mock"
	accmock "github.com/goharbor/harbor/src/testing/pkg/accessory"
	"github.com/stretchr/testify/require"
)

// The trigger is a temporary startup config supplied by the feature test
// suite. A tag resolving to an unscanned digest must not be returned via 304.
func TestCoderpunchManifestPolicy(t *testing.T) {
	if os.Getenv("CP_POLICY_TEST") != "1" {
		t.Skip("run features/policy/test.sh")
	}
	require.True(t, cppolicy.Restricted("prod"))
	oldArtifacts, oldAccess, oldScans := artifact.Ctl, accessory.Mgr, scan.DefaultController
	t.Cleanup(func() { artifact.Ctl = oldArtifacts; accessory.Mgr = oldAccess; scan.DefaultController = oldScans })
	artifacts := artmock.NewController(t)
	artifact.Ctl = artifacts
	scans := scanmock.NewController(t)
	scan.DefaultController = scans
	accessories := accmock.NewManager(t)
	accessory.Mgr = accessories
	mock.OnAnything(accessories, "List").Return([]model.Accessory{}, nil).Twice()
	mock.OnAnything(scans, "GetReport").Return(nil, nil).Times(4)
	for _, tc := range []struct{ repo, origin, method string }{
		{"prod/app", "", http.MethodGet},
		{"source/app", "prod", http.MethodHead},
		{"source/app", "", http.MethodHead},
	} {
		item := &artifact.Artifact{}
		item.ID, item.ProjectID, item.RepositoryName = 1, 2, tc.repo
		item.Digest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
		artifacts.On("GetByReference", mock.Anything, tc.repo, "latest", mock.Anything).Return(item, nil).Once()
		req := httptest.NewRequest(tc.method, "/v2/"+tc.repo+"/manifests/latest", nil)
		req.Header.Set("If-None-Match", item.Digest)
		input := &beego.BeegoInput{}
		input.SetParam(":splat", tc.repo)
		input.SetParam(":reference", "latest")
		ctx := context.WithValue(req.Context(), router.ContextKeyInput{}, input)
		if tc.origin != "" {
			ctx = cplinks.WithOrigin(ctx, tc.origin)
		}
		rr := httptest.NewRecorder()
		getManifest(rr, req.WithContext(ctx))
		if tc.repo == "source/app" && tc.origin == "" {
			require.Equal(t, http.StatusNotModified, rr.Code)
		} else {
			require.Equal(t, http.StatusPreconditionFailed, rr.Code)
		}
	}
}
