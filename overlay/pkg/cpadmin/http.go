// SPDX-License-Identifier: Apache-2.0

package cpadmin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/goharbor/harbor/src/common/security"
	"github.com/goharbor/harbor/src/lib/config"
)

const FeaturesPath = "/api/cp/v1/features"
const PortalPath = "/api/cp/v1/portal"

type contextKey struct{}

func reply(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func fail(w http.ResponseWriter, status int, msg string) {
	reply(w, status, map[string]string{"error": msg})
}

// Prepare must run before authentication. It also precedes the outer database
// transaction, avoiding a second checked-out connection for each write.
func Prepare(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if active == nil || (r.Method == "GET" && r.URL.Path == "/api/v2.0/ping") {
			next.ServeHTTP(w, r)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		s, err := active.read(ctx)
		cancel()
		if err != nil {
			fail(w, 503, "Unable to load feature settings")
			return
		}
		ctx, err = s.bind(r.Context())
		if err != nil {
			fail(w, 503, "Unable to apply feature settings")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, contextKey{}, s)))
	})
}

func PackagesAllowed(ctx context.Context) bool {
	if active == nil {
		return true
	}
	s, ok := ctx.Value(contextKey{}).(snapshot)
	return ok && s.enabled("packages", true)
}

func ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if active == nil {
		http.NotFound(w, req)
		return
	}
	ctx := req.Context()
	s, ok := ctx.Value(contextKey{}).(snapshot)
	if !ok {
		fail(w, 503, "Feature settings unavailable")
		return
	}
	if req.URL.Path == PortalPath {
		if req.Method != "GET" {
			w.Header().Set("Allow", "GET")
			fail(w, 405, "Expected GET")
			return
		}
		reply(w, 200, active.publicPreferences(s))
		return
	}
	user, ok := security.FromContext(ctx)
	if !ok || !user.IsAuthenticated() || !user.IsSysAdmin() || user.IsSolutionUser() {
		fail(w, 403, "Harbor administrator access required")
		return
	}
	writable := !config.ReadOnly(ctx)
	switch req.Method {
	case http.MethodGet:
	case http.MethodPost:
		if !writable {
			fail(w, 403, "Harbor is read-only")
			return
		}
		kind, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
		if err != nil || kind != "application/json" {
			fail(w, 415, "Expected application/json")
			return
		}
		b, err := io.ReadAll(http.MaxBytesReader(w, req.Body, (1<<20)+1024))
		if err != nil {
			fail(w, 413, "Request too large")
			return
		}
		var c change
		if strictJSON(b, &c) != nil || !c.validShape() {
			fail(w, 400, "Invalid change request")
			return
		}
		if c.Revision != s.Revision {
			fail(w, 409, conflict.Error())
			return
		}
		bounded, cancel := context.WithTimeout(ctx, 35*time.Second)
		s, err = active.save(bounded, user.GetUsername(), c)
		cancel()
		if err != nil {
			switch {
			case errors.Is(err, conflict):
				fail(w, 409, conflict.Error())
			case errors.Is(err, invalid):
				fail(w, 400, "Check feature availability, package routes, project links, issuer restrictions or transfer settings")
			case errors.Is(err, unavailable):
				fail(w, 503, "Check Jobservice and the configured transfer profile")
			default:
				fail(w, 503, "Could not confirm the change. Refresh before retrying.")
			}
			return
		}
	default:
		w.Header().Set("Allow", "GET, POST")
		fail(w, 405, "Expected GET or POST")
		return
	}
	data, err := active.overview(ctx, s, writable)
	if err != nil {
		fail(w, 503, "Unable to load transfer profiles. Refresh before retrying.")
		return
	}
	data.History = active.history(ctx, s.Revision)
	reply(w, 200, data)
}
