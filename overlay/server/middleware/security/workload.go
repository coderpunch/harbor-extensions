// SPDX-License-Identifier: Apache-2.0

package security

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/goharbor/harbor/src/common/security"
	robotCtx "github.com/goharbor/harbor/src/common/security/robot"
	robot_ctl "github.com/goharbor/harbor/src/controller/robot"
	"github.com/goharbor/harbor/src/lib/config"
	"github.com/goharbor/harbor/src/lib/errors"
	lib_http "github.com/goharbor/harbor/src/lib/http"
	"github.com/goharbor/harbor/src/pkg/workloadidentity"
)

type workloadVerifier interface {
	StaticBlocked(int64, string, string) bool
	Verify(context.Context, string, string) (workloadidentity.Target, bool)
}

func currentWorkloads(ctx context.Context) workloadVerifier {
	if v := workloadidentity.ForContext(ctx); v != nil {
		return v
	}
	return nil
}

// Stop on every recognized attempt. Harbor's normal generator chain tries
// another auth method on nil, which must never happen with a workload JWT.
func handleWorkload(w http.ResponseWriter, r *http.Request, next http.Handler, verify workloadVerifier, robots robot_ctl.Controller) bool {
	if verify == nil {
		return false
	}
	user, password, basic := r.BasicAuth()
	if !basic {
		return false
	}
	blocked := verify.StaticBlocked(0, user, "")
	// A system lock has no project delimiter. A typo in an imported name
	// must not prevent a human (including admin) from correcting the policy.
	// The native robot generator also checks the immutable ID after lookup.
	if blocked && !strings.Contains(user, "+") && !strings.HasPrefix(user, config.RobotPrefix(r.Context())) {
		blocked = false
	}
	if !blocked && !strings.HasPrefix(user, workloadidentity.Prefix) {
		return false
	}
	r.Header.Del("Authorization")
	reject := func() bool {
		lib_http.SendError(w, errors.UnauthorizedError(nil))
		return true
	}
	if blocked || workloadidentity.ExchangeDisabled(r.Context()) {
		return reject()
	}
	service := r.URL.Query()["service"]
	if r.Method != http.MethodGet || r.URL.Path != "/service/token" || len(service) != 1 || service[0] != "harbor-registry" {
		return reject()
	}
	target, ok := verify.Verify(r.Context(), user, password)
	if !ok {
		return reject()
	}

	robot, err := robots.Get(r.Context(), target.ID, &robot_ctl.Option{WithPermission: true})
	// Internal scanner robots are project-scoped too, but hidden from users.
	if err != nil || robot == nil || robot.ID != target.ID || robot.Name != target.Name ||
		!robot.Visible || !robot.Editable || robot.Disabled ||
		(robot.ExpiresAt != -1 && robot.ExpiresAt <= time.Now().Unix()) {
		return reject()
	}
	ctx := workloadidentity.WithExpiry(r.Context(), target.Expiry, robot.ExpiresAt)
	// Only an explicit mounted opt-in plus a system binding can change
	// the expected level. Never infer it from the live account.
	if target.System {
		if robot.Level != robot_ctl.LEVELSYSTEM || robot.ProjectID != 0 {
			return reject()
		}
		ctx = workloadidentity.WithSystemExchange(ctx)
	} else if robot.Level != robot_ctl.LEVELPROJECT || robot.ProjectID <= 0 {
		return reject()
	}
	ctx = security.NewContext(ctx, robotCtx.NewSecurityContext(robot))
	next.ServeHTTP(w, r.WithContext(ctx))
	return true
}
