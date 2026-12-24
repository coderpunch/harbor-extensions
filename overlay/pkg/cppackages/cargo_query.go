// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const cargoSearchPath = "api/v1/crates"

var cargoSearchTerms = regexp.MustCompile("^[A-Za-z0-9_ -]{0,128}$")

// Cargo search is the sole query-bearing Cargo route. Never forward its
// parameters upstream. Bound the encoded request before allocating a map.
func cargoSearchQuery(r *http.Request, path string) bool {
	if path != cargoSearchPath || r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	_, _, ok := parseCargoSearch(r.URL.RawQuery)
	return ok
}

func parseCargoSearch(raw string) (string, int, bool) {
	if len(raw) > 512 {
		return "", 0, false
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return "", 0, false
	}
	for k, v := range values {
		if (k != "q" && k != "per_page") || len(v) != 1 {
			return "", 0, false
		}
	}
	limit := 10
	if values.Has("per_page") {
		n := values.Get("per_page")
		limit, err = strconv.Atoi(n)
		if err != nil || limit < 1 || limit > 100 || strconv.Itoa(limit) != n {
			return "", 0, false
		}
	}
	term := values.Get("q")
	return strings.ToLower(strings.TrimSpace(term)), limit, cargoSearchTerms.MatchString(term)
}
