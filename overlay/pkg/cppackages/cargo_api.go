// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

func cargoOwnerPath(suffix string) string {
	rest, ok := strings.CutPrefix(suffix, cargoSearchPath+"/")
	if !ok {
		return ""
	}
	name, ok := strings.CutSuffix(rest, "/owners")
	if !ok || !cargoName.MatchString(name) {
		return ""
	}
	return name
}

func (repo repository) cargoSources(ctx context.Context, store packageStore, visit func(repository, packageStore) (bool, error)) error {
	for i, source := range repo.linkedRoutes(ctx) {
		current := store
		if i > 0 {
			native, ok := store.(nativeStore)
			if !ok {
				return errRegistry
			}
			client, ok := native.registry.(*registryClient)
			if !ok {
				return errRegistry
			}
			target, err := source.packageStore(ctx, client.transport)
			if err != nil {
				return err
			}
			current = target
		}
		stop, err := visit(source, current)
		if err != nil || stop {
			return err
		}
	}
	return nil
}

type cargoOwner struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
	Name  string `json:"name"`
}

// Cargo permits teams as owners. Publish and yank remain project permissions.
// Returning the project principal avoids listing individual Harbor members.
func (repo repository) cargoOwners(ctx context.Context, store packageStore, name string) (any, error) {
	var owner cargoOwner
	err := repo.cargoSources(ctx, store, func(source repository, current packageStore) (bool, error) {
		_, err := source.cargoSummary(ctx, current, name)
		if errors.Is(err, errMissing) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if source.ID <= 0 || source.ID > math.MaxUint32 {
			return false, errIntegrity
		}
		owner = cargoOwner{ID: source.ID, Login: "harbor:" + source.Project, Name: "Harbor project " + source.Project}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	if owner.ID == 0 {
		return nil, errMissing
	}
	return map[string]any{"users": []cargoOwner{owner}}, nil
}

func (repo repository) cargoSearch(ctx context.Context, store packageStore, lookup cargoLookup, term string, limit int) (any, error) {
	seen := make(map[string]bool)
	rows := []cargoSearchRow{}
	checked := 0
	err := repo.cargoSources(ctx, store, func(source repository, current packageStore) (bool, error) {
		names, err := lookup(ctx, source, term)
		if err != nil {
			return false, err
		}
		for _, name := range names {
			if seen[name] {
				continue
			}
			// Each candidate is rechecked through the exact OCI route. Bound
			// the work even across many linked projects. Never silently
			// truncate the reported total or return partial storage errors.
			checked++
			if checked > 128 {
				return false, errCargoBroad
			}
			row, err := source.cargoSummary(ctx, current, name)
			if errors.Is(err, errMissing) {
				continue
			}
			if err != nil {
				return false, err
			}
			seen[name] = true
			if row.MaxVersion != "" {
				rows = append(rows, row)
			}
		}
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := strings.ToLower(rows[i].Name), strings.ToLower(rows[j].Name)
		if strings.HasPrefix(a, term) != strings.HasPrefix(b, term) {
			return strings.HasPrefix(a, term)
		}
		return a < b
	})
	return map[string]any{"crates": rows[:min(limit, len(rows))], "meta": map[string]int{"total": len(rows)}}, nil
}

func (repo repository) serveCargoAPI(w http.ResponseWriter, r *http.Request, suffix string, store packageStore, lookup cargoLookup) bool {
	if suffix != cargoSearchPath && !strings.HasPrefix(suffix, cargoSearchPath+"/") {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	var response any
	var err error
	switch name := cargoOwnerPath(suffix); {
	case suffix == cargoSearchPath:
		term, limit, ok := parseCargoSearch(r.URL.RawQuery)
		if !ok {
			cargoError(w, 400, "invalid Cargo search")
			return true
		}
		response, err = repo.cargoSearch(ctx, store, lookup, term, limit)
	case name != "" && r.URL.RawQuery == "":
		response, err = repo.cargoOwners(ctx, store, name)
	default:
		err = errMissing
	}
	switch {
	case errors.Is(err, errMissing):
		cargoError(w, 404, "crate or operation not found")
	case errors.Is(err, errCargoBroad):
		cargoError(w, 422, "too many candidates, narrow the Cargo search")
	case err != nil:
		cargoError(w, 502, "Cargo catalog unavailable")
	default:
		body, _ := json.Marshal(response)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		if r.Method == http.MethodGet {
			_, _ = w.Write(body)
		}
	}
	return true
}
