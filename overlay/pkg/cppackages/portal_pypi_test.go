// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/goharbor/harbor/src/common/rbac"
	"github.com/goharbor/harbor/src/common/security"
	"github.com/stretchr/testify/require"
)

func TestPortalPyPIDistributions(t *testing.T) {
	ctx := security.NewContext(t.Context(), portalUser{principal: principal{action: rbac.ActionPull}, kind: "local"})
	store := cacheTestStore(t)
	const query = "&format=pypi&name=Demo_Pkg"
	raw := []byte(`{"demo-pkg":{
		"demo-pkg-1.0.tar.gz":{},
		"demo_pkg-2.0-py3-none-any.whl":{},
		"demo_pkg-3.0-cp311-cp311-win_amd64.whl":{},
		"demo_pkg-4.0-py3-none-any.whl":{"requires_python":">=3.14"},
		"demo_pkg-5.0-1-py2.py3-none-any.whl":{},
		"demo_pkg-5.0-cp312-cp312-win_amd64.whl":{},
		"demo_pkg-5.0.zip":{}
	}}`)
	require.NoError(t, store.Save(ctx, pypiMetadata, raw, true))
	routes := repositories{"pypi/demo": {Project: "demo", ID: 7, Storage: "harbor", Format: "pypi"}}
	w := portalRequest(ctx, routes, store, query)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.JSONEq(t, `{"project":"demo","format":"pypi","name":"demo-pkg","versions":[
		{"version":"5.0","pypi":{"source":true,"wheel":true,"generic_py3":true}},
		{"version":"4.0","pypi":{"source":false,"wheel":true,"generic_py3":false}},
		{"version":"3.0","pypi":{"source":false,"wheel":true,"generic_py3":false}},
		{"version":"2.0","pypi":{"source":false,"wheel":true,"generic_py3":true}},
		{"version":"1.0","pypi":{"source":true,"wheel":false,"generic_py3":false}}
	]}`, w.Body.String())
}

func TestPortalPyPIAvailableFilesOnly(t *testing.T) {
	ctx := security.NewContext(t.Context(), portalUser{principal: principal{action: rbac.ActionPull}, kind: "local"})
	store := cacheTestStore(t)
	repo := cacheMetadataFixture(t, "pypi")
	repo.ID, repo.Storage, repo.Upstream.Refresh = 7, "harbor", 300
	key := repo.indexCacheKey("simple/demo-pkg/")
	project := pypiProject{Name: "demo-pkg"}
	project.Meta.APIVersion = "1.0"
	for _, file := range []pypiFile{
		{Filename: "demo_pkg-1.0-py3-none-any.whl", Yanked: "withdrawn"},
		{Filename: "demo_pkg-1.0.tar.gz"},
		{Filename: "demo_pkg-2.0-py3-none-any.whl", Yanked: true},
		{Filename: "demo_pkg-2.0-cp312-cp312-win_amd64.whl"},
		{Filename: "demo_pkg-3.0-py3-none-any.whl", Yanked: ""},
		{Filename: "demo_pkg-4.0-py3-none-any.whl", RequiresPython: ">=3.12"},
		{Filename: "demo_pkg-5.0-py3-none-any.whl", Yanked: false},
	} {
		file.URL = file.Filename
		file.Hashes = map[string]string{"sha256": fmt.Sprintf("%x", sha256.Sum256(nil))}
		project.Files = append(project.Files, file)
	}
	data, err := json.Marshal(project)
	require.NoError(t, err)
	stamp, err := json.Marshal(cacheStamp{Checked: time.Now().Unix(), Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(data))})
	require.NoError(t, err)
	require.NoError(t, store.Save(ctx, ".meta/"+key, data, true))
	require.NoError(t, store.Save(ctx, ".meta/.checked/"+key, stamp, true))
	w := portalRequest(ctx, repositories{"pypi/demo": repo}, store, "&format=pypi&name=demo-pkg")
	require.Equal(t, 200, w.Code, w.Body.String())
	require.JSONEq(t, `{"project":"demo","format":"pypi","name":"demo-pkg","versions":[
		{"version":"5.0","pypi":{"source":false,"wheel":true,"generic_py3":true}},
		{"version":"4.0","pypi":{"source":false,"wheel":true,"generic_py3":false}},
		{"version":"3.0","yanked":true,"pypi":{"source":false,"wheel":false,"generic_py3":false}},
		{"version":"2.0","pypi":{"source":false,"wheel":true,"generic_py3":false}},
		{"version":"1.0","pypi":{"source":true,"wheel":false,"generic_py3":false}}
	]}`, w.Body.String())
}
