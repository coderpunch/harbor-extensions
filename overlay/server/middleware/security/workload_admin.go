// SPDX-License-Identifier: Apache-2.0

package security

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"

	"github.com/goharbor/harbor/src/common/security"
	"github.com/goharbor/harbor/src/pkg/workloadidentity"
	strict "sigs.k8s.io/json"
)

// WorkloadIdentityAdmin inspects the effective policy or validates a proposed
// GitOps file. It never stores requests or fetches URLs from request bodies.
func WorkloadIdentityAdmin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	fail := func(code int, msg string) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
	}
	sc, ok := security.FromContext(r.Context())
	if !ok || !sc.IsAuthenticated() || !sc.IsSysAdmin() || sc.IsSolutionUser() {
		fail(http.StatusForbidden, "Harbor administrator access required")
		return
	}
	v := workloadidentity.ForContext(r.Context())
	disabled := workloadidentity.ExchangeDisabled(r.Context())
	switch r.Method {
	case http.MethodGet:
		_ = json.NewEncoder(w).Encode(map[string]any{
			"enabled":           v != nil && !disabled,
			"mounted":           workloadidentity.Active() != nil,
			"exchange_disabled": disabled,
			"config":            v.Configuration(),
		})
		return
	case http.MethodPost:
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" {
			fail(http.StatusUnsupportedMediaType, "expected application/json")
			return
		}
	default:
		w.Header().Set("Allow", "GET, POST")
		fail(http.StatusMethodNotAllowed, "expected GET or POST")
		return
	}
	var request struct {
		Username string          `json:"username"`
		Config   json.RawMessage `json:"config"`
		Override json.RawMessage `json:"override"`
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, (1<<20)+256))
	if err != nil {
		fail(http.StatusRequestEntityTooLarge, "request too large")
		return
	}
	problems, err := strict.UnmarshalStrict(data, &request)
	count := 0
	for _, present := range []bool{request.Username != "", request.Config != nil, request.Override != nil} {
		if present {
			count++
		}
	}
	if err != nil || len(problems) > 0 || count != 1 {
		fail(http.StatusBadRequest, "provide exactly one of config, override or username")
		return
	}
	result := map[string]any{"valid": true}
	if request.Override != nil {
		if _, err := workloadidentity.WithConfig(r.Context(), request.Override); err != nil {
			fail(http.StatusBadRequest, err.Error())
			return
		}
	} else if request.Config != nil {
		if err := workloadidentity.Validate(request.Config); err != nil {
			fail(http.StatusBadRequest, err.Error())
			return
		}
	} else {
		count, err := v.Probe(r.Context(), request.Username)
		if err != nil {
			fail(http.StatusBadRequest, err.Error())
			return
		}
		result["usable_keys"] = count
	}
	_ = json.NewEncoder(w).Encode(result)
}
