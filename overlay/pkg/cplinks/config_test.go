// SPDX-License-Identifier: Apache-2.0

package cplinks

import (
	"strings"
	"testing"

	"github.com/distribution/distribution/v3/registry/auth/token"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/common/security"
	"github.com/goharbor/harbor/src/controller/project"
	"github.com/goharbor/harbor/src/pkg/project/models"
	mocksecurity "github.com/goharbor/harbor/src/testing/common/security"
	mockproject "github.com/goharbor/harbor/src/testing/controller/project"
)

func TestLinkConfiguration(t *testing.T) {
	for _, bad := range []string{
		`{}`, `{"projects":null}`, `{"projects":{"demo":[]}}`,
		`{"projects":{"demo":["demo"]}}`, `{"projects":{"demo":["../other"]}}`,
		`{"projects":{"demo":["base","base"]}}`, `{"projects":{"demo":["base"],"demo":["new"]}}`,
		`{"projects":{"demo":["base"]},"unexpected":true}`,
	} {
		_, err := readConfig(strings.NewReader(bad))
		require.Error(t, err, bad)
	}
	cfg, err := readConfig(strings.NewReader(`{"projects":{"demo":["stable","testing"]}}`))
	require.NoError(t, err)
	require.Equal(t, []string{"stable", "testing"}, cfg.Projects["demo"])
}

func TestPullOnly(t *testing.T) {
	prev := config
	t.Cleanup(func() { config = prev })
	scope := func(actions ...string) *token.ResourceActions {
		return &token.ResourceActions{Type: "repository", Name: "demo/app", Actions: actions}
	}
	read := scope("pull")
	config = configuration{}
	require.False(t, PullOnly(t.Context(), []*token.ResourceActions{read}))
	config = configuration{Projects: map[string][]string{"demo": {"base"}}}
	require.True(t, PullOnly(t.Context(), []*token.ResourceActions{read}))
	for _, scopes := range [][]*token.ResourceActions{
		nil, {scope("pull", "push")}, {read, scope("push")}, {scope("delete")}, {scope("*")},
	} {
		require.False(t, PullOnly(t.Context(), scopes))
	}
}

func TestBoundGrants(t *testing.T) {
	prev, old := config, project.Ctl
	t.Cleanup(func() { config = prev; project.Ctl = old })
	config = configuration{Projects: map[string][]string{"demo": {"approved", "shared"}}}
	ctl := mockproject.NewController(t)
	project.Ctl = ctl
	origin := &models.Project{Name: "demo", ProjectID: 1}
	target := &models.Project{Name: "approved", ProjectID: 2}
	shared := &models.Project{Name: "shared", ProjectID: 3}
	for _, p := range []*models.Project{origin, target, shared} {
		ctl.On("GetByName", mock.Anything, p.Name).Return(p, nil)
	}
	principal := mocksecurity.NewContext(t)
	principal.On("IsAuthenticated").Return(true)
	sec := Bind(principal, map[string][]int64{"demo/app": {1, 2, 3}})
	ctx := security.NewContext(t.Context(), sec)
	got, err := Repositories(ctx, "demo/app")
	require.NoError(t, err)
	require.Equal(t, []Repository{{"demo/app", 1, nil}, {"approved/app", 2, []string{"demo"}}, {"shared/app", 3, []string{"demo"}}}, got)
	got, err = Repositories(ctx, "demo/other")
	require.NoError(t, err)
	require.Empty(t, got)
	target.ProjectID = 9 // deleted and re-created
	got, err = Repositories(ctx, "demo/app")
	require.NoError(t, err)
	require.Equal(t, []Repository{{"demo/app", 1, nil}, {"shared/app", 3, []string{"demo"}}}, got)
	origin.RegistryID = 7
	_, err = Repositories(ctx, "demo/app")
	require.Error(t, err)
	origin.RegistryID = 0
	origin.ProjectID = 11
	got, err = Repositories(ctx, "demo/app")
	require.NoError(t, err)
	require.Empty(t, got)
}

func TestRequestConfigAndBounds(t *testing.T) {
	prev := config
	config = configuration{}
	t.Cleanup(func() { config = prev })
	require.JSONEq(t, `{"projects":{}}`, string(BaseConfig()))
	data := []byte(`{"projects":{"a":["b"],"b":["c"],"c":["d"],"d":["e"]}}`)
	ctx, err := WithConfig(t.Context(), data)
	require.NoError(t, err)
	data[0] = '!'
	require.Equal(t, []string{"b"}, current(ctx).Projects["a"])
	require.Empty(t, current(t.Context()).Projects)
	off, err := WithConfig(ctx, BaseConfig())
	require.NoError(t, err)
	require.Empty(t, current(off).Projects)
	for _, bad := range []string{
		`{"projects":{"a":["b"],"b":["c"],"c":["a"]}}`,
		`{"projects":{"a":["b"],"b":["c"],"c":["d"],"d":["e"],"e":["f"]}}`,
		`{"projects":{"a":["b","c"],"b":["d","e","f","g"],"c":["d","e","f","g"],"d":["p","q","r"],"e":["p","q","r"],"f":["p","q","r"],"g":["p","q","r"]}}`,
	} {
		require.Error(t, Validate([]byte(bad)))
		_, err := WithConfig(ctx, []byte(bad))
		require.Error(t, err)
	}
}

func TestRankedPathsAndProxyFilter(t *testing.T) {
	old := project.Ctl
	t.Cleanup(func() { project.Ctl = old })
	ctl := mockproject.NewController(t)
	project.Ctl = ctl
	projects := map[string]*models.Project{}
	for i, name := range []string{"src", "first", "cache", "second"} {
		p := &models.Project{ProjectID: int64(i + 1), Name: name}
		projects[name] = p
		ctl.On("GetByName", mock.Anything, name).Return(p, nil)
	}
	cache := projects["cache"]
	cache.RegistryID = 9
	cache.Metadata = map[string]string{models.ProMetaProxyCacheFilterPattern: "team/**"}
	graph, err := WithConfig(t.Context(), []byte(`{"projects":{"src":["first","second"],"first":["cache"],"second":["cache"]}}`))
	require.NoError(t, err)
	principal := mocksecurity.NewContext(t)
	principal.On("IsAuthenticated").Return(true)
	const repo = "src/team/image"
	ctx := security.NewContext(graph, Bind(principal, map[string][]int64{repo: {1, 2, 3, 4}}))
	lookup := func() []Repository {
		got, err := Repositories(ctx, repo)
		require.NoError(t, err)
		return got
	}
	require.Equal(t, []Repository{
		{repo, 1, nil}, {"first/team/image", 2, []string{"src"}},
		{"cache/team/image", 3, []string{"src", "first"}}, {"second/team/image", 4, []string{"src"}},
	}, lookup())
	projects["first"].ProjectID = 20
	got := lookup()
	require.Len(t, got, 3)
	require.Equal(t, []string{"src", "second"}, got[2].Ancestors)
	cache.Metadata[models.ProMetaProxyCacheFilterPattern] = "other/**"
	require.Len(t, lookup(), 2)
	cache.Metadata[models.ProMetaProxyCacheFilterKind] = "regex"
	cache.Metadata[models.ProMetaProxyCacheFilterPattern] = "["
	_, err = Repositories(ctx, repo)
	require.Error(t, err)
	projects["second"].ProjectID = 40
	require.Empty(t, lookup())
}
