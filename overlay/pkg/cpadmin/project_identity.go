// SPDX-License-Identifier: Apache-2.0

package cpadmin

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/goharbor/harbor/src/common"
	"github.com/goharbor/harbor/src/common/rbac"
	rbacProject "github.com/goharbor/harbor/src/common/rbac/project"
	"github.com/goharbor/harbor/src/common/security"
	"github.com/goharbor/harbor/src/common/security/local"
	"github.com/goharbor/harbor/src/controller/project"
	"github.com/goharbor/harbor/src/controller/robot"
	"github.com/goharbor/harbor/src/lib/config"
	harborErrors "github.com/goharbor/harbor/src/lib/errors"
	"github.com/goharbor/harbor/src/pkg/permission/types"
	"github.com/goharbor/harbor/src/pkg/workloadidentity"
)

// ProjectIdentityPath does not expose the whole administrator configuration.
const ProjectIdentityPath = "/api/cp/v1/project-identity"

type projectEdit struct {
	Revision string            `json:"revision"`
	Username string            `json:"username"`
	Subject  string            `json:"subject"`
	Claims   map[string]string `json:"claims"`
	Disabled *bool             `json:"disabled"`
}

type robotReview struct {
	id, projectID     int64
	generation, alias string
}

// Native permission updates first update the robot row. Remember its version
// before loading grants, then lock that same version when saving. A concurrent
// role/secret change or deletion forces another review.
func (review *robotReview) check(ctx context.Context, tx *sql.Tx) error {
	var generation string
	err := tx.QueryRowContext(ctx, `SELECT xmin::text FROM public.robot
        WHERE id=$1 AND project_id=$2 AND visible AND NOT disabled FOR SHARE`, review.id, review.projectID).Scan(&generation)
	if errors.Is(err, sql.ErrNoRows) || err == nil && generation != review.generation {
		return conflict
	}
	return err
}

func projectID(raw string) (int64, bool) {
	q, err := url.ParseQuery(raw)
	text := q.Get("project_id")
	n, parseErr := strconv.ParseInt(text, 10, 64)
	return n, err == nil && parseErr == nil && n > 0 && strconv.FormatInt(n, 10) == text && len(q) == 1 && len(q["project_id"]) == 1
}

func canManageRobots(ctx context.Context, actor security.Context, id int64) bool {
	resource := rbacProject.NewNamespace(id).Resource(rbac.ResourceRobot)
	return actor.Can(ctx, rbac.ActionRead, resource) && actor.Can(ctx, rbac.ActionUpdate, resource)
}

// Mirror Harbor's project-robot no-escalation checks, including the stronger
// role requirement for member creation or updates. Never delegate wildcard,
// cross-project, system, hidden, expired or legacy robots.
func controlsRobot(ctx context.Context, actor security.Context, id int64, b workloadidentity.ProjectBinding, r *robot.Robot, isProjectAdmin func() bool) bool {
	if r == nil || r.ProjectID != id || r.ID != b.RobotID || r.Name != b.RobotName ||
		r.Level != robot.LEVELPROJECT || !r.Visible || !r.Editable || r.Disabled ||
		(r.ExpiresAt != -1 && r.ExpiresAt <= time.Now().Unix()) || len(r.Permissions) != 1 {
		return false
	}
	scope := rbacProject.NewNamespace(id)
	p := r.Permissions[0]
	if p == nil || p.Kind != robot.LEVELPROJECT || p.Scope != scope.Resource().String() || len(p.Access) == 0 {
		return false
	}
	memberChecked := false
	for _, permission := range p.Access {
		if permission == nil || permission.Resource == "" || permission.Resource == "*" || permission.Action == "" || permission.Action == "*" ||
			(permission.Effect != "" && permission.Effect != types.EffectAllow && permission.Effect != types.EffectDeny) {
			return false
		}
		resource := permission.Resource
		if resource == rbac.ResourceProject {
			resource = rbac.ResourceSelf
		}
		if resource == rbac.ResourceMember && (permission.Action == rbac.ActionCreate || permission.Action == rbac.ActionUpdate) &&
			permission.Effect != types.EffectDeny && !memberChecked {
			if !actor.IsSysAdmin() && !isProjectAdmin() {
				return false
			}
			memberChecked = true
		}
		if !actor.Can(ctx, permission.Action, scope.Resource(resource)) {
			return false
		}
	}
	return true
}

func parseProjectEdit(w http.ResponseWriter, req *http.Request) *projectEdit {
	media, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		fail(w, 415, "Expected application/json")
		return nil
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, req.Body, 64<<10))
	if err != nil {
		fail(w, 413, "Request exceeds 64 KiB or could not be read")
		return nil
	}
	var c projectEdit
	if !utf8.Valid(data) || strictJSON(data, &c) != nil || c.Revision == "" || c.Username == "" || c.Subject == "" || c.Claims == nil || c.Disabled == nil {
		fail(w, 400, "Provide revision, username, subject, claims and disabled")
		return nil
	}
	return &c
}

// ServeProjectIdentity lets a human robot manager update only the subject,
// additional claims and pause state of an explicitly delegated binding.
func ServeProjectIdentity(w http.ResponseWriter, req *http.Request) {
	if active == nil || workloadidentity.Active() == nil {
		http.NotFound(w, req)
		return
	}
	ctx, cancel := context.WithTimeout(req.Context(), 10*time.Second)
	defer cancel()
	s, ok := ctx.Value(contextKey{}).(snapshot)
	if !ok {
		fail(w, 503, "Feature settings unavailable")
		return
	}
	id, ok := projectID(req.URL.RawQuery)
	if !ok {
		fail(w, 400, "Expected one positive numeric project_id")
		return
	}
	sc, _ := security.FromContext(ctx)
	human, ok := sc.(*local.SecurityContext)
	if !ok || human == nil || !human.IsAuthenticated() || human.User().Deleted || human.User().UserID <= 0 ||
		!canManageRobots(ctx, human, id) {
		fail(w, 403, "Project robot management access required")
		return
	}
	writable := !config.ReadOnly(ctx)
	var edit *projectEdit
	switch req.Method {
	case http.MethodGet:
	case http.MethodPost:
		if !writable {
			fail(w, 403, "Harbor is read-only")
			return
		}
		edit = parseProjectEdit(w, req)
		if edit == nil {
			return
		}
		if edit.Revision != s.Revision {
			fail(w, 409, conflict.Error())
			return
		}
	default:
		w.Header().Set("Allow", "GET, POST")
		fail(w, 405, "Expected GET or POST")
		return
	}

	isProjectAdmin := func() bool {
		roles, err := project.Ctl.ListRoles(ctx, id, human.User())
		return err == nil && slices.Contains(roles, common.RoleProjectAdmin)
	}
	v := workloadidentity.ForContext(ctx)
	bindings := []workloadidentity.ProjectBinding{}
	for _, b := range v.ProjectBindings(id) {
		review := robotReview{id: b.RobotID, projectID: id, alias: b.Username}
		if edit != nil {
			if edit.Username != b.Username {
				continue
			}
			err := active.db.QueryRowContext(ctx, `SELECT xmin::text FROM public.robot WHERE id=$1 AND project_id=$2`, b.RobotID, id).Scan(&review.generation)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				fail(w, 503, "Robot lookup failed")
				return
			}
		}
		current, err := robot.Ctl.Get(ctx, b.RobotID, &robot.Option{WithPermission: true})
		if harborErrors.IsNotFoundErr(err) {
			continue
		}
		if err != nil {
			fail(w, 503, "Robot lookup failed")
			return
		}
		if !controlsRobot(ctx, human, id, b, current, isProjectAdmin) {
			continue
		}
		if edit == nil {
			bindings = append(bindings, b)
			continue
		}
		data, err := v.EditProjectBinding(id, edit.Username, edit.Subject, edit.Claims, *edit.Disabled)
		if err != nil {
			fail(w, 400, "Invalid subject or claim constraints")
			return
		}
		updated, err := active.saveChecked(ctx, human.GetUsername(), change{Action: "bindings", Revision: s.Revision, Bindings: data}, &review)
		switch {
		case errors.Is(err, conflict):
			fail(w, 409, conflict.Error())
		case errors.Is(err, invalid):
			fail(w, 400, "Invalid or conflicting project binding")
		case err != nil:
			fail(w, 503, "Could not confirm the change. Refresh before retrying.")
		default:
			reply(w, 200, map[string]string{"revision": updated.Revision})
		}
		return
	}
	if edit != nil {
		fail(w, 403, "Binding unavailable for project delegation")
		return
	}
	reply(w, 200, map[string]any{"project_id": id, "revision": s.Revision, "writable": writable, "bindings": bindings})
}

func (review *robotReview) target() string {
	return fmt.Sprintf("project/%d/robot/%d/%s", review.projectID, review.id, review.alias)
}
