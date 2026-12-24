// SPDX-License-Identifier: Apache-2.0

package cporg

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"
	"unicode/utf8"

	strict "sigs.k8s.io/json"

	"github.com/goharbor/harbor/src/common/models"
	"github.com/goharbor/harbor/src/common/security"
	"github.com/goharbor/harbor/src/lib/config"
)

const Path = "/api/cp/v1/organizations"

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, reason string) {
	reply(w, status, map[string]string{"error": reason})
}

// Only accept Harbor user sessions or user credentials. A similarly named
// robot, scoped registry token, solution or workload is never a delegate.
func principal(ctx context.Context) (Actor, bool) {
	s, ok := security.FromContext(ctx)
	if !ok || s == nil || s.Name() != "local" || !s.IsAuthenticated() || s.IsSolutionUser() {
		return Actor{}, false
	}
	local, ok := s.(interface{ User() *models.User })
	if !ok {
		return Actor{}, false
	}
	u := local.User()
	if u == nil || u.Deleted || !validIdentity(u.UserID, u.Username) || u.Username != s.GetUsername() {
		return Actor{}, false
	}
	return Actor{UserID: u.UserID, Username: u.Username, SystemAdmin: s.IsSysAdmin(), ExternalAdmin: u.AdminRoleInAuth}, true
}

func decode(w http.ResponseWriter, r *http.Request) *Change {
	kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || kind != "application/json" {
		fail(w, 415, "Expected application/json")
		return nil
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 512<<10))
	if err != nil {
		fail(w, 413, "Unable to read request within 512 KiB limit")
		return nil
	}
	var c Change
	problems, err := strict.UnmarshalStrict(b, &c)
	if err != nil || len(problems) != 0 || !utf8.Valid(b) {
		fail(w, 400, "Invalid organization change")
		return nil
	}
	if err := c.validate(); err != nil {
		fail(w, 400, err.Error())
		return nil
	}
	return &c
}

// ServeHTTP runs after Harbor authentication and CSRF checks, outside the
// default request transaction. Authorization is repeated in the write transaction.
func ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if active == nil || r.URL.Path != Path {
		http.NotFound(w, r)
		return
	}
	a, ok := principal(r.Context())
	if !ok {
		fail(w, 403, errForbidden.Error())
		return
	}
	writable := !config.ReadOnly(r.Context())
	var change *Change
	switch r.Method {
	case http.MethodGet:
	case http.MethodPost:
		if !writable {
			fail(w, 403, "Harbor is read-only")
			return
		}
		change = decode(w, r)
		if change == nil {
			return
		}
	default:
		w.Header().Set("Allow", "GET, POST")
		fail(w, 405, "Expected GET or POST")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	view, err := execute(ctx, active, a, change)
	switch err {
	case nil:
		view.Writable = writable
		reply(w, 200, view)
	case errForbidden:
		fail(w, 403, err.Error())
	case errConflict, errProject, errAccount, errUsage, errDrift, errPolicy, errGroup, errRobots:
		fail(w, 409, err.Error())
	default:
		if errors.Is(err, context.Canceled) {
			return
		}
		fail(w, 503, "Could not confirm organization state. Refresh before retrying.")
	}
}
