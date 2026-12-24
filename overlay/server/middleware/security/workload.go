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
	APIEnabled() bool
	VerifyAPI(context.Context, string, string) (workloadidentity.Target, workloadidentity.APIResult)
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
	reject := func() bool {
		r.Header.Del("Authorization")
		lib_http.SendError(w, errors.UnauthorizedError(nil))
		return true
	}
	api := strings.HasPrefix(r.URL.Path, "/api/v2.0/")
	// These routes can dispatch to the human OIDC or cookie generators.
	// A workload JWT sent to another API must never inherit those rights.
	apiCredentialRoute := strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/service/token"
	if apiCredentialRoute && verify.APIEnabled() && len(r.Header.Values("Authorization")) > 1 {
		return reject()
	}
	user, token, basic := r.BasicAuth()
	if basic {
		blocked := verify.StaticBlocked(0, user, "")
		// A system lock has no project delimiter. A typo in an imported
		// robot name must not prevent a human from correcting the policy.
		// The native robot generator also checks the ID after lookup.
		if blocked && !strings.Contains(user, "+") && !strings.HasPrefix(user, config.RobotPrefix(r.Context())) {
			blocked = false
		}
		if blocked {
			return reject()
		}
		if !strings.HasPrefix(user, workloadidentity.Prefix) {
			return false
		}
	} else {
		scheme, credential, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if !apiCredentialRoute || !verify.APIEnabled() || !strings.EqualFold(scheme, "Bearer") {
			return false
		}
		token = strings.TrimSpace(credential)
	}
	if len(r.Header.Values("Authorization")) != 1 {
		return reject()
	}

	var target workloadidentity.Target
	if api || !basic {
		var result workloadidentity.APIResult
		target, result = verify.VerifyAPI(r.Context(), user, token)
		if result == workloadidentity.APINativeOIDC && !basic {
			// Try only the native OIDC generator for other human issuers
			// and audiences. Never use a browser session as fallback.
			human := (&idToken{}).Generate(r)
			if human == nil {
				return reject()
			}
			next.ServeHTTP(w, r.WithContext(security.NewContext(r.Context(), human)))
			return true
		}
		if !api || result != workloadidentity.APIAuthenticated || workloadidentity.ExchangeDisabled(r.Context()) {
			return reject()
		}
	} else {
		service := r.URL.Query()["service"]
		if r.Method != http.MethodGet || r.URL.Path != "/service/token" ||
			len(service) != 1 || service[0] != "harbor-registry" || workloadidentity.ExchangeDisabled(r.Context()) {
			return reject()
		}
		var ok bool
		target, ok = verify.Verify(r.Context(), user, token)
		if !ok {
			return reject()
		}
	}
	r.Header.Del("Authorization")
	robot, err := robots.Get(r.Context(), target.ID, &robot_ctl.Option{WithPermission: true})
	// Internal scanner robots are project-scoped too, but hidden from users.
	if err != nil || robot == nil || robot.ID != target.ID || robot.Name != target.Name ||
		!robot.Visible || !robot.Editable || robot.Disabled ||
		(api && !target.Expiry.After(time.Now())) ||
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
		if !api {
			ctx = workloadidentity.WithSystemExchange(ctx)
		}
	} else if robot.Level != robot_ctl.LEVELPROJECT || robot.ProjectID <= 0 ||
		(target.ProjectID != 0 && target.ProjectID != robot.ProjectID) {
		return reject()
	}
	ctx = security.NewContext(ctx, robotCtx.NewSecurityContext(robot))
	next.ServeHTTP(w, r.WithContext(ctx))
	return true
}
