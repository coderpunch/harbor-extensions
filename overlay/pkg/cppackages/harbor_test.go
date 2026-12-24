// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/common"
	"github.com/goharbor/harbor/src/common/rbac"
	"github.com/goharbor/harbor/src/common/utils"
	"github.com/goharbor/harbor/src/controller/project"
	"github.com/goharbor/harbor/src/controller/robot"
	"github.com/goharbor/harbor/src/lib/config"
	_ "github.com/goharbor/harbor/src/pkg/config/inmemory"
	"github.com/goharbor/harbor/src/pkg/permission/types"
	"github.com/goharbor/harbor/src/pkg/robot/model"
	"github.com/goharbor/harbor/src/server/middleware/security"
	mockproject "github.com/goharbor/harbor/src/testing/controller/project"
	mockrobot "github.com/goharbor/harbor/src/testing/controller/robot"
)

// Exercise Harbor's own Basic authentication and RBAC evaluator. Only the
// database-backed controllers and remote repository are simulated.
func TestHarborRobot(t *testing.T) {
	oldCfg, oldProjects, oldRobots := config.DefaultCfgManager, project.Ctl, robot.Ctl
	t.Cleanup(func() { config.DefaultCfgManager, project.Ctl, robot.Ctl = oldCfg, oldProjects, oldRobots })
	config.InitWithSettings(map[string]any{common.AUTHMode: common.DBAuth, common.RobotNamePrefix: "robot$"})
	projects := mockproject.NewController(t)
	robots := mockrobot.NewController(t)
	project.Ctl, robot.Ctl = projects, robots
	p := &project.Project{ProjectID: 7, Name: "demo"}
	projects.On("GetByName", mock.Anything, p.Name).Return(p, nil)
	projects.On("Get", mock.Anything, p.ProjectID, mock.Anything).Return(p, nil)
	reader := &robot.Robot{
		Robot:    model.Robot{ID: 19, Name: "robot$demo+reader", ProjectID: p.ProjectID, ExpiresAt: -1, Salt: "fixture", Secret: utils.Encrypt("test", "fixture", utils.SHA256)},
		Editable: true, Level: robot.LEVELPROJECT,
		Permissions: []*robot.Permission{{Scope: "/project/7", Kind: "project", Namespace: p.Name, Access: []*types.Policy{{Resource: rbac.ResourceRepository, Action: rbac.ActionPull, Effect: types.EffectAllow}}}},
	}
	robots.On("List", mock.Anything, mock.Anything, &robot.Option{WithPermission: true}).Return([]*robot.Robot{reader}, nil)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected upstream request")
		}
		w.WriteHeader(200)
	}))
	defer upstream.Close()
	repos, err := load(file(t, `{"repositories":[`+strings.Replace(entry, "https://repo.test", upstream.URL, 1)+`]}`))
	require.NoError(t, err)
	handler := security.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		repos.serve(w, r, project.Ctl.GetByName, upstream.Client().Transport)
	}))
	for method, expected := range map[string]int{"GET": 200, "PUT": 403} {
		req := httptest.NewRequest(method, prefix+"npm/demo/fixture", nil)
		req.SetBasicAuth(reader.Name, "test")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		require.Equal(t, expected, w.Code)
	}
}
