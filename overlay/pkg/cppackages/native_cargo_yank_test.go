// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/common/rbac"
)

func TestCargoYankPaths(t *testing.T) {
	const api = "api/v1/crates/"
	require.Equal(t, "DELETE", cargoYankMethod(api+"Foo_bar/1.0.1-rc.1+linux/yank"))
	require.Equal(t, "PUT", cargoYankMethod(api+"Foo_bar/1.0.1-rc.1+linux/unyank"))
	for _, suffix := range []string{
		"new", "x/1.2.3", "x/1.2/yank", "x/1.2.3/yank/more", "x/1.2.3/yank/",
		"../1.0.0/yank", "x/1.2.3/owners", "x/1.2.3/YANK", "/1.0.0/yank", "x//unyank",
	} {
		require.Empty(t, cargoYankMethod(api+suffix))
	}
}

func TestCargoYankAuthorization(t *testing.T) {
	for method, op := range map[string]string{"DELETE": "yank", "PUT": "unyank"} {
		for _, tc := range []struct {
			method     string
			storage    string
			publish    bool
			source     *upstream
			permission rbac.Action
			want       int
		}{
			{method, "harbor", true, nil, rbac.ActionPull, 403},
			{method, "harbor", true, nil, rbac.ActionDelete, 403},
			{method, "harbor", false, nil, rbac.ActionPush, 405},
			{method, "external", true, nil, rbac.ActionPush, 405},
			{method, "harbor", false, &upstream{}, rbac.ActionPush, 403},
			{"POST", "harbor", true, nil, rbac.ActionPush, 405},
		} {
			repos := repositories{"cargo/demo": {Format: "cargo", Storage: tc.storage, Publish: tc.publish, Upstream: tc.source, ID: 7, Project: "demo"}}
			req := request(tc.method, "cargo/demo/api/v1/crates/x/1.0.0/"+op, tc.permission)
			w := httptest.NewRecorder()
			repos.serve(w, req, findProject, nil)
			require.Equal(t, tc.want, w.Code, "%s %s on %s", tc.method, op, tc.storage)
			if tc.method == "POST" {
				require.Equal(t, "GET, HEAD, "+method, w.Header().Get("Allow"))
			}
		}
	}
}

type cargoYankStore struct {
	*cargoTestStore
	writes int
	fail   bool
}

func (s *cargoYankStore) Save(ctx context.Context, key string, value []byte, replace bool) error {
	s.writes++
	if s.fail {
		return errRegistry
	}
	return s.cargoTestStore.Save(ctx, key, value, replace)
}

func TestCargoYank(t *testing.T) {
	s := &cargoYankStore{cargoTestStore: &cargoTestStore{data: map[string][]byte{}}}
	const api = "api/v1/crates/Fixture/1.2.3/"
	const key = ".meta/fi/xt/fixture"
	const file = "crates/Fixture/1.2.3/download"
	for _, v := range []string{"1.0.0", "1.2.3", "1.4.0"} {
		archive := cargoTestArchive(t, "Fixture", v, "src/lib.rs")
		body := cargoTestPayload(`{"name":"Fixture","vers":"`+v+`"}`, archive)
		require.Equal(t, 200, cargoTestRequest(t, s, "PUT", "api/v1/crates/new", body).Code)
	}
	initial := cargoTestRequest(t, s, "GET", "fi/xt/fixture", nil)
	archive := bytes.Clone(s.data[file])
	before := bytes.Split(initial.Body.Bytes(), []byte("\n"))
	s.writes = 0
	for turn, op := range []struct{ method, name string }{{"DELETE", "yank"}, {"PUT", "unyank"}} {
		// Retries return success without another index revision.
		for range 2 {
			w := cargoTestRequest(t, s, op.method, api+op.name, nil)
			require.Equal(t, 200, w.Code)
			require.JSONEq(t, `{"ok":true}`, w.Body.String())
		}
		require.Equal(t, turn+1, s.writes)
		next := cargoTestRequest(t, s, "GET", "fi/xt/fixture", nil)
		if turn == 0 {
			require.NotEqual(t, initial.Header().Get("ETag"), next.Header().Get("ETag"))
		}
		require.True(t, bytes.HasSuffix(next.Body.Bytes(), []byte("\n")))
		after := bytes.Split(next.Body.Bytes(), []byte("\n"))
		require.Equal(t, before[0], after[0])
		require.Equal(t, before[2], after[2])
		var entry cargoEntry
		require.NoError(t, json.Unmarshal(before[1], &entry))
		entry.Yanked = op.name == "yank"
		want, err := json.Marshal(entry)
		require.NoError(t, err)
		require.JSONEq(t, string(want), string(after[1]))
		require.Equal(t, archive, s.data[file])
	}
	s.fail = true
	last := bytes.Clone(s.data[key])
	require.Equal(t, 502, cargoTestRequest(t, s, "DELETE", api+"yank", nil).Code)
	require.Equal(t, last, s.data[key])
}

func TestCargoYankInvalid(t *testing.T) {
	const api = "api/v1/crates/Foo/1.0.0/yank"
	const key = ".meta/3/f/foo"
	row := `{"name":"Foo","vers":"1.0.0","yanked":false,"cksum":"` + strings.Repeat("a", 64) + `"}` + "\n"
	s := &cargoYankStore{cargoTestStore: &cargoTestStore{data: map[string][]byte{"3/f/foo": []byte(row)}}}
	require.Equal(t, 404, cargoTestRequest(t, s, "DELETE", api, nil).Code)
	s.data[key] = []byte(row)
	require.Equal(t, 400, cargoTestRequest(t, s, "DELETE", api, []byte("bad")).Code)
	for _, unknown := range []string{"foo/1.0.0", "Foo/2.0.0", "Foo/1.0.0+extra"} {
		require.Equal(t, 404, cargoTestRequest(t, s, "DELETE", "api/v1/crates/"+unknown+"/yank", nil).Code)
	}
	for _, invalid := range []string{row + row, row + "malformed\n", strings.TrimSpace(row), strings.Replace(row, `"yanked":false`, `"yanked":false,"yanked":true`, 1)} {
		s.data[key] = []byte(invalid)
		require.Equal(t, 502, cargoTestRequest(t, s, "DELETE", api, nil).Code)
	}
	require.Zero(t, s.writes)
}
