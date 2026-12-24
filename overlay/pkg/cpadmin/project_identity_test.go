// SPDX-License-Identifier: Apache-2.0

package cpadmin

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/common/rbac"
	"github.com/goharbor/harbor/src/controller/robot"
	"github.com/goharbor/harbor/src/pkg/permission/types"
	"github.com/goharbor/harbor/src/pkg/workloadidentity"
)

type delegatePermissions struct {
	adminUser
	grants map[types.Resource][]types.Action
}

func (p delegatePermissions) Can(_ context.Context, a types.Action, r types.Resource) bool {
	for _, grant := range p.grants[r] {
		if grant == a {
			return true
		}
	}
	return false
}

func TestProjectIdentityScope(t *testing.T) {
	ctx := t.Context()
	actor := delegatePermissions{grants: map[types.Resource][]types.Action{
		"/project/7/robot":      {rbac.ActionRead, rbac.ActionUpdate},
		"/project/7":            {rbac.ActionRead},
		"/project/7/member":     {rbac.ActionUpdate},
		"/project/7/repository": {rbac.ActionPull},
	}}
	require.True(t, canManageRobots(ctx, actor, 7))
	require.False(t, canManageRobots(ctx, actor, 5))
	actor.grants["/project/7/robot"] = []types.Action{rbac.ActionRead}
	require.False(t, canManageRobots(ctx, actor, 7))
	b := workloadidentity.ProjectBinding{Username: "wi-pull", RobotID: 14, RobotName: "robot$abc+pull"}
	account := func() *robot.Robot {
		r := &robot.Robot{}
		r.ID, r.ProjectID, r.Name, r.ExpiresAt, r.Visible, r.Editable, r.Level = 14, 7, b.RobotName, -1, true, true, robot.LEVELPROJECT
		r.Permissions = []*robot.Permission{{Scope: "/project/7", Kind: robot.LEVELPROJECT, Namespace: "abc", Access: []*types.Policy{
			{Resource: rbac.ResourceRepository, Action: rbac.ActionPull},
			{Resource: rbac.ResourceProject, Action: rbac.ActionRead},
		}}}
		return r
	}
	no := func() bool { return false }
	yes := func() bool { return true }
	require.True(t, controlsRobot(ctx, actor, 7, b, account(), no))
	require.False(t, controlsRobot(ctx, actor, 8, b, account(), yes))
	require.False(t, controlsRobot(ctx, actor, 7, b, nil, yes))
	for name, mutate := range map[string]func(*robot.Robot){
		"hidden":       func(r *robot.Robot) { r.Visible = false },
		"old":          func(r *robot.Robot) { r.Editable = false },
		"deleted":      func(r *robot.Robot) { r.ID++ },
		"renamed":      func(r *robot.Robot) { r.Name += "new" },
		"paused":       func(r *robot.Robot) { r.Disabled = true },
		"expired":      func(r *robot.Robot) { r.ExpiresAt = 1 },
		"system":       func(r *robot.Robot) { r.Level = robot.LEVELSYSTEM },
		"missing role": func(r *robot.Robot) { r.Permissions = nil },
		"other scope":  func(r *robot.Robot) { r.Permissions[0].Scope = "/project/77" },
		"all projects": func(r *robot.Robot) { r.Permissions[0].Scope = robot.SCOPEALLPROJECT },
		"extra role":   func(r *robot.Robot) { r.Permissions = append(r.Permissions, nil) },
		"wildcard":     func(r *robot.Robot) { r.Permissions[0].Access[0].Action = rbac.ActionAll },
		"unheld grant": func(r *robot.Robot) { r.Permissions[0].Access[0].Action = rbac.ActionPush },
	} {
		r := account()
		mutate(r)
		require.False(t, controlsRobot(ctx, actor, 7, b, r, yes), name)
	}
	r := account()
	r.Permissions[0].Access = append(r.Permissions[0].Access, &types.Policy{Resource: rbac.ResourceMember, Action: rbac.ActionUpdate})
	require.False(t, controlsRobot(ctx, actor, 7, b, r, no))
	require.True(t, controlsRobot(ctx, actor, 7, b, r, yes))
}

func TestProjectIdentityInput(t *testing.T) {
	id, ok := projectID("project_id=7")
	require.True(t, ok)
	require.Equal(t, int64(7), id)
	for _, bad := range []string{"", "project_id=-1", "project_id=0", "project_id=007", "project_id=7&project_id=7", "project_id=7&admin=1", "project_id=1.0", "project_id=7;%"} {
		_, ok := projectID(bad)
		require.False(t, ok, bad)
	}
	const valid = `{"revision":"3","username":"wi-release","subject":"build","claims":{},"disabled":false}`
	read := func(data, kind string, code int) *projectEdit {
		req := httptest.NewRequest("POST", ProjectIdentityPath, strings.NewReader(data))
		req.Header.Set("Content-Type", kind)
		w := httptest.NewRecorder()
		result := parseProjectEdit(w, req)
		require.Equal(t, code, w.Code)
		return result
	}
	require.NotNil(t, read(valid, "application/json; charset=utf-8", 200))
	require.Nil(t, read(valid, "text/plain", 415))
	require.Nil(t, read(strings.Repeat("x", 65537), "application/json", 413))
	for _, bad := range []string{
		strings.Replace(valid, `"claims":{}`, `"claims":null`, 1),
		strings.Replace(valid, `"disabled":false`, `"disabled":null`, 1),
		strings.Replace(valid, `"claims":{}`, `"claims":{"a":"b","a":"c"}`, 1),
		strings.Replace(valid, `"subject"`, `"subject":"b","subject"`, 1),
		strings.Replace(valid, `"claims":{}`, `"claims":{"a":["b"]}`, 1),
		strings.Replace(valid, `"username"`, `"api_access":true,"username"`, 1),
		strings.Replace(valid, `"username"`, `"robot_id":12,"username"`, 1),
		strings.Replace(valid, `"username"`, `"issuer_claims":{},"username"`, 1),
		strings.Replace(valid, `"username"`, `"jwks_url":"https://elsewhere","username"`, 1),
		strings.Replace(valid, `"username"`, `"config":{},"username"`, 1),
		strings.Replace(valid, "build", "\xff", 1),
	} {
		require.Nil(t, read(bad, "application/json", 400))
	}
}
