// SPDX-License-Identifier: Apache-2.0

package security

import (
	"context"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/goharbor/harbor/src/common/security"
	robotCtx "github.com/goharbor/harbor/src/common/security/robot"
	robot_ctl "github.com/goharbor/harbor/src/controller/robot"
	"github.com/goharbor/harbor/src/lib/errors"
	lib_http "github.com/goharbor/harbor/src/lib/http"
	"github.com/goharbor/harbor/src/pkg/workloadidentity"
)

type workloadVerifier interface {
	Verify(context.Context, string, string) (workloadidentity.Target, bool)
}

var workloads workloadVerifier

func init() {
	path, enabled := os.LookupEnv("HARBOR_WORKLOAD_IDENTITY_CONFIG")
	if !enabled {
		return
	}
	v, err := workloadidentity.Load(path)
	if err != nil {
		log.Fatal("invalid workload identity configuration: ", err)
	}
	workloads = v
}

// Stop on every recognized attempt. Harbor's normal generator chain tries
// another auth method on nil, which must never happen with a workload JWT.
func handleWorkload(w http.ResponseWriter, r *http.Request, next http.Handler, verify workloadVerifier, robots robot_ctl.Controller) bool {
	if verify == nil {
		return false
	}
	user, password, basic := r.BasicAuth()
	if !basic || !strings.HasPrefix(user, workloadidentity.Prefix) {
		return false
	}
	r.Header.Del("Authorization")
	reject := func() bool {
		lib_http.SendError(w, errors.UnauthorizedError(nil))
		return true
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
	if err != nil || robot == nil || robot.ID != target.ID || robot.Name != target.Name ||
		!robot.Editable || robot.Disabled || robot.Level != robot_ctl.LEVELPROJECT || robot.ProjectID <= 0 ||
		(robot.ExpiresAt != -1 && robot.ExpiresAt <= time.Now().Unix()) {
		return reject()
	}
	ctx := workloadidentity.WithExpiry(r.Context(), target.Expiry, robot.ExpiresAt)
	ctx = security.NewContext(ctx, robotCtx.NewSecurityContext(robot))
	next.ServeHTTP(w, r.WithContext(ctx))
	return true
}
