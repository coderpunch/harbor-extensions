// SPDX-License-Identifier: Apache-2.0

package cpchallenge

import (
	"net/http"
	"reflect"
	"testing"
)

func response(status int, fields ...string) *http.Response {
	r := &http.Response{StatusCode: status, Header: make(http.Header)}
	for _, field := range fields {
		r.Header.Add("WWW-Authenticate", field)
	}
	return r
}

func TestRegistryChallenges(t *testing.T) {
	basic := Challenge{"basic", map[string]string{"realm": "Harbor"}}
	bearer := Challenge{"bearer", map[string]string{
		"realm":   "https://auth.example.test/service/token?x=1&y=2",
		"service": "Harbor", "scope": "repository:demo/img:pull,push",
	}}
	const basicField = `Basic realm="Harbor"`
	const bearerField = `Bearer realm="https://auth.example.test/service/token?x=1&y=2",service="Harbor",scope="repository:demo/img:pull,push"`
	for _, tc := range []struct {
		name   string
		fields []string
		want   []Challenge
	}{
		{"absent", nil, nil},
		{"basic", []string{basicField}, []Challenge{basic}},
		{"basic without parameters", []string{"Basic"}, []Challenge{{"basic", map[string]string{}}}},
		{"bearer", []string{bearerField}, []Challenge{bearer}},
		{"separate fields", []string{basicField, bearerField}, []Challenge{basic, bearer}},
		{"combined field", []string{bearerField + ", " + basicField}, []Challenge{bearer, basic}},
		{"case and whitespace", []string{"\t bAsIc\t ReAlM = Harbor  "}, []Challenge{basic}},
		{"quoted escapes", []string{`Basic realm="part, \"two\" \\ path"`}, []Challenge{{"basic", map[string]string{"realm": `part, "two" \ path`}}}},
		{"unsupported", []string{"Negotiate"}, []Challenge{{"negotiate", map[string]string{}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ResponseChallenges(response(http.StatusUnauthorized, tc.fields...))
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestOnlyUnauthorized(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusForbidden, http.StatusProxyAuthRequired} {
		if got := ResponseChallenges(response(status, `Basic realm="test"`)); got != nil {
			t.Fatalf("status %d gave %#v", status, got)
		}
	}
	if got := ResponseChallenges(nil); got != nil {
		t.Fatalf("nil response gave %#v", got)
	}
}

func TestMalformedFieldsDoNotSelectFallback(t *testing.T) {
	for _, invalid := range []string{
		`Bearer realm="truncated`, `Bearer realm="escape\`,
		`Bearer realm="one",REALM="two"`, `Bearer realm="one" service="two"`,
		`Bearer realm=`, `realm="orphan"`, `Bearer,service=`, "Bearer\r\n",
	} {
		got := ResponseChallenges(response(http.StatusUnauthorized, "Basic", invalid))
		if len(got) != 1 || got[0].Scheme != "invalid" {
			t.Errorf("%q gave %#v, want unsupported challenge", invalid, got)
		}
	}
}
