// SPDX-License-Identifier: Apache-2.0

package workloadidentity

import (
	"encoding/json"
	"github.com/stretchr/testify/require"
	"net/http"
	"strings"
	"testing"
)

const delegatedFixture = `{"bindings":[
    {"username":"wi-build","issuer":"https://issuer.test","audience":"release","jwks_url":"https://issuer.test/key",
        "issuer_claims":{"/team/id":"project-a"},"claim_paths":true,"subject":"old","claims":{"branch":"main"},
        "robot_id":1,"robot_name":"robot$a+build","federated_only":true,"delegate_project_id":2,"api_access":true,"disabled":true},
    {"username":"wi-other","issuer":"https://issuer.test","audience":"release","jwks_url":"https://issuer.test/key",
        "issuer_claims":{"/team/id":"project-a"},"claim_paths":true,"subject":"other",
        "robot_id":2,"robot_name":"robot$b+build","federated_only":true,"api_access":true}
]}`

func TestDelegatedBinding(t *testing.T) {
	v, err := parse(strings.NewReader(delegatedFixture), http.DefaultClient)
	require.NoError(t, err)
	require.Empty(t, v.ProjectBindings(0))
	require.Empty(t, v.ProjectBindings(3))
	data := v.ProjectBindings(2)
	require.Len(t, data, 1)
	require.Equal(t, "wi-build", data[0].Username)
	public, err := json.Marshal(data)
	require.NoError(t, err)
	for _, hidden := range []string{"wi-other", "jwks", "robot$b", "ca_bundle", "discovery_url"} {
		require.NotContains(t, string(public), hidden)
	}
	data[0].IssuerClaims["/team/id"] = "elsewhere"
	data[0].Claims["branch"] = "all"
	require.JSONEq(t, delegatedFixture, string(v.Configuration()))
	next, err := v.EditProjectBinding(2, "wi-build", "new", map[string]string{}, false)
	require.NoError(t, err)
	saved, err := v.override(next)
	require.NoError(t, err)
	b := saved.bindings["wi-build"]
	require.Equal(t, "new", b.Subject)
	require.False(t, b.Disabled)
	require.Empty(t, b.Claims)
	require.True(t, saved.StaticBlocked(1, "robot$a+build", ""))
	require.True(t, b.matchesClaims(map[string]json.RawMessage{"team": json.RawMessage(`{"id":"project-a"}`)}))
	require.False(t, b.matchesClaims(map[string]json.RawMessage{"team": json.RawMessage(`{"id":"another"}`)}))
	require.False(t, b.matchesClaims(nil))
	require.True(t, v.bindings["wi-build"].Disabled)
	require.JSONEq(t, delegatedFixture, string(v.Configuration()))

	// Supplying a less restrictive rule under the same name cannot replace
	// the deployment constraint. Both independent rules must match.
	forged, err := saved.EditProjectBinding(2, "wi-build", "new", map[string]string{"/team/id": "wrong"}, false)
	require.NoError(t, err)
	override, err := v.override(forged)
	require.NoError(t, err)
	require.False(t, override.bindings["wi-build"].matchesClaims(map[string]json.RawMessage{"team": json.RawMessage(`{"id":"wrong"}`)}))

	for _, id := range []int64{-1, 0, 3} {
		_, err = v.EditProjectBinding(id, "wi-build", "new", map[string]string{}, false)
		require.Error(t, err)
	}
	for _, name := range []string{"wi-other", "wi-unknown", ""} {
		_, err = v.EditProjectBinding(2, name, "new", map[string]string{}, false)
		require.Error(t, err)
	}
	for _, bad := range []string{"", " new", "a\tb", "a\u0000b", strings.Repeat("é", 513)} {
		_, err = v.EditProjectBinding(2, "wi-build", bad, map[string]string{}, false)
		require.Error(t, err)
	}
	many := map[string]string{}
	for i := 0; i < 33; i++ {
		many[strings.Repeat("a", i+1)] = "value"
	}
	for _, bad := range []map[string]string{nil, many, {"": "main"}, {"branch": " "}, {strings.Repeat("k", 257): "main"}} {
		_, err = v.EditProjectBinding(2, "wi-build", "new", bad, false)
		require.Error(t, err)
	}
	for _, edit := range [][2]string{
		{`"delegate_project_id":2`, `"delegate_project_id":1`},
		{`"delegate_project_id":2`, `"delegate_project_id":-1`},
		{`"wi-build"`, `"wi-renamed"`},
		{`"subject":"old"`, `"subject":"other"`},
		{`"project-a"`, `"project-b"`},
		{`"api_access":true`, `"api_access":false`},
		{`"wi-other"`, `"wi-other","delegate_project_id":2`},
		{`"federated_only":true`, `"federated_only":false`},
	} {
		_, err = v.override([]byte(strings.Replace(delegatedFixture, edit[0], edit[1], 1)))
		require.Error(t, err, "%v", edit)
	}
	// System administrators can revoke editing without lifting password locks.
	revoked, err := v.override([]byte(strings.Replace(delegatedFixture, `"delegate_project_id":2,`, "", 1)))
	require.NoError(t, err)
	require.Empty(t, revoked.ProjectBindings(2))
	require.True(t, revoked.StaticBlocked(1, "robot$a+build", ""))
}
