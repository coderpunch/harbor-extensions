// SPDX-License-Identifier: Apache-2.0

package cpadmin

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A theme is public. Only accept display text, colors and static files
// under Portal's images directory. Never expose a raw settings document.
type theme map[string]string

var (
	imagePath = regexp.MustCompile(`^/images/(?:[a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\.(?:svg|png|jpe?g|webp|ico)$`)
	color     = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
)

func themeField(key, value string) bool {
	switch key {
	case "logoLight", "logoDark", "faviconLight", "faviconDark", "loginImage":
		return value == "" || len(value) <= 256 && imagePath.MatchString(value)
	case "loginBackground", "headerLight", "headerDark":
		return value == "" || color.MatchString(value)
	case "name", "loginTitle", "introduction":
		limit := map[string]int{"name": 80, "loginTitle": 160, "introduction": 512}[key]
		return utf8.RuneCountInString(value) <= limit && strings.TrimSpace(value) == value &&
			strings.IndexFunc(value, unicode.IsControl) < 0
	default:
		return false
	}
}

// Validate both administrator requests and persisted settings, including
// duplicate and null fields. Empty fields inherit the mounted theme.
func (t *theme) UnmarshalJSON(data []byte) error {
	var fields map[string]*string
	if len(data) > 16<<10 || strictJSON(data, &fields) != nil || fields == nil {
		return invalid
	}
	out := theme{}
	for k, v := range fields {
		if v == nil || !themeField(k, *v) {
			return invalid
		}
		if *v != "" {
			out[k] = *v
		}
	}
	*t = out
	return nil
}

func (r *repository) publicPreferences(s snapshot) map[string]any {
	result := map[string]any{}
	for key, enabled := range r.portal(s) {
		result[key] = enabled
	}
	if result["branding"] == true && len(s.Theme) > 0 {
		result["theme"] = s.Theme
	}
	return result
}
