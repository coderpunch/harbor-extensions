// SPDX-License-Identifier: Apache-2.0

package workloadidentity

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/distribution/distribution/v3/registry/auth/token"
	"github.com/stretchr/testify/require"
)

func TestSystemRobotPolicy(t *testing.T) {
	var project binding
	require.NoError(t, json.Unmarshal([]byte(testBinding), &project))
	system := project
	system.Level, system.FederatedOnly = "system", true
	system.Username, system.RobotID, system.RobotName = "wi-system", 53, "robot$global-reader"
	encode := func(cfg configuration) []byte {
		t.Helper()
		raw, err := json.Marshal(cfg)
		require.NoError(t, err)
		return raw
	}
	defaults, err := parse(bytes.NewReader([]byte(testConfig)), http.DefaultClient)
	require.NoError(t, err)
	require.False(t, (*Verifier)(nil).AllowsSystemRobots())
	require.False(t, defaults.AllowsSystemRobots())
	require.False(t, defaults.SecretlessCreation(true, "system", "global-reader"))
	mounted := configuration{AllowSystemRobots: true, SecretlessSystemPrefix: "global-", Bindings: []binding{}}
	require.NoError(t, Validate(encode(mounted)))
	mounted.Bindings = []binding{project}
	base, err := parse(bytes.NewReader(encode(mounted)), http.DefaultClient)
	require.NoError(t, err)
	require.True(t, base.AllowsSystemRobots())
	require.True(t, base.SecretlessCreation(true, "system", "global-reader"))
	require.False(t, base.SecretlessCreation(false, "system", "global-scanner"))
	require.False(t, base.SecretlessCreation(true, "system", "reader"))
	require.False(t, base.SecretlessCreation(true, "project", "global-reader"))
	require.False(t, base.SecretlessCreation(true, "other", "global-reader"))

	enabled := mounted
	enabled.Bindings = []binding{project, system}
	_, err = defaults.override(encode(enabled))
	require.Error(t, err, "cannot opt in from a live override")
	changed := enabled
	changed.SecretlessSystemPrefix = "new-"
	_, err = base.override(encode(changed))
	require.Error(t, err, "creation prefix must remain deployment-controlled")
	effective, err := base.override(encode(enabled))
	require.NoError(t, err)
	require.JSONEq(t, string(encode(enabled)), string(effective.Configuration()))
	require.True(t, effective.StaticBlocked(system.RobotID, "renamed", "hash"))
	require.True(t, effective.StaticBlocked(0, system.RobotName, ""))
	require.False(t, effective.StaticBlocked(project.RobotID, project.RobotName, "hash"))
	require.Error(t, preserveLocks(effective, base))
	system.Disabled = true
	enabled.Bindings = []binding{project, system}
	suspended, err := base.override(encode(enabled))
	require.NoError(t, err)
	require.NoError(t, preserveLocks(effective, suspended))
	require.True(t, suspended.StaticBlocked(system.RobotID, system.RobotName, "hash"))

	for name, edit := range map[string]func(*configuration){
		"prefix without opt-in":  func(c *configuration) { c.AllowSystemRobots = false },
		"binding without opt-in": func(c *configuration) { c.SecretlessSystemPrefix = ""; c.AllowSystemRobots = false },
		"invalid prefix":         func(c *configuration) { c.SecretlessSystemPrefix = "*" },
		"project name":           func(c *configuration) { c.Bindings[0].RobotName = project.RobotName },
		"static secret enabled":  func(c *configuration) { c.Bindings[0].FederatedOnly = false },
		"unknown level":          func(c *configuration) { c.Bindings[0].Level = "global" },
		"implicit promotion":     func(c *configuration) { c.Bindings[0].Level = "" },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := mounted
			cfg.Bindings = []binding{system}
			edit(&cfg)
			require.Error(t, Validate(encode(cfg)))
		})
	}
}

func TestLimitSystemScopes(t *testing.T) {
	scope := func(name string, actions ...string) *token.ResourceActions {
		return &token.ResourceActions{Type: "repository", Name: name, Actions: actions}
	}
	allowed := []*token.ResourceActions{
		scope("a/app", "pull", "push", "delete", "scanner-pull"),
		scope("b/app", "pull"), scope("c/app", "push"),
		{Type: "registry", Name: "catalog", Actions: []string{"*"}},
		scope("missing/app", "pull"),
	}
	LimitSystemScopes(allowed, []*token.ResourceActions{
		scope("a/app", "pull", "scanner-pull"), scope("b/app", "push"), scope("d/app", "push"),
		{Type: "registry", Name: "catalog", Actions: []string{"*"}},
	})
	require.Equal(t, []string{"pull"}, allowed[0].Actions)
	for _, item := range allowed[1:] {
		require.Empty(t, item.Actions)
	}
}
