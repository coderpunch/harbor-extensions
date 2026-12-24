// SPDX-License-Identifier: Apache-2.0

package cplinks

import (
	"strings"
	"testing"

	"github.com/docker/distribution/registry/auth/token"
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
		`{}`, `{"projects":{}}`, `{"projects":{"demo":[]}}`,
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
	require.False(t, PullOnly([]*token.ResourceActions{read}))
	config = configuration{Projects: map[string][]string{"demo": {"base"}}}
	require.True(t, PullOnly([]*token.ResourceActions{read}))
	for _, scopes := range [][]*token.ResourceActions{
		nil, {scope("pull", "push")}, {read, scope("push")}, {scope("delete")}, {scope("*")},
	} {
		require.False(t, PullOnly(scopes))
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
	require.Equal(t, []Repository{{"demo/app", 1}, {"approved/app", 2}, {"shared/app", 3}}, got)
	got, err = Repositories(ctx, "demo/other")
	require.NoError(t, err)
	require.Empty(t, got)
	target.ProjectID = 9 // deleted and re-created
	got, err = Repositories(ctx, "demo/app")
	require.NoError(t, err)
	require.Equal(t, []Repository{{"demo/app", 1}, {"shared/app", 3}}, got)
	shared.RegistryID = 7
	_, err = Repositories(ctx, "demo/app")
	require.Error(t, err)
	origin.ProjectID = 11
	got, err = Repositories(ctx, "demo/app")
	require.NoError(t, err)
	require.Empty(t, got)
}
