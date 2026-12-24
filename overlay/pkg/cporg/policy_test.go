// SPDX-License-Identifier: Apache-2.0

package cporg

import (
	"encoding/json"
	"errors"
	"maps"
	"testing"
)

func TestPolicyInput(t *testing.T) {
	for _, body := range []string{
		`{"auto_scan":true,"auto_scan":false}`,
		`{"AutoScan":true}`,
		`{"enable_content_trust_cosign":true}`,
		`{"require_cosign":"true"}`,
		`{"auto_sbom_generation":null}`,
		`{"block_severity":null}`,
	} {
		var p Policy
		if json.Unmarshal([]byte(body), &p) == nil {
			t.Errorf("accepted %s", body)
		}
	}
	for _, threshold := range []string{"", "low", "medium", "high", "critical", "unknown", "HIGH", "none", "High ", "1"} {
		c := exampleChange()
		c.Organization.Policy = &Policy{BlockSeverity: threshold}
		wantValid := threshold == "" || threshold == "low" || threshold == "medium" || threshold == "high" || threshold == "critical"
		if (c.validate() == nil) != wantValid {
			t.Errorf("validation for %q", threshold)
		}
	}
	if (Change{Action: "delete", Organization: Organization{Name: "west", Revision: "8", Policy: &Policy{}}}).validate() == nil {
		t.Error("accepted policy during delete")
	}
}

func TestPreserveStrongerSeverity(t *testing.T) {
	for _, tc := range []struct{ enabled, prior, want string }{
		{"true", "low", "low"}, {"TRUE", "medium", "medium"}, {"1", "critical", "high"},
		{"false", "low", "high"}, {"true", "", "none"}, {"true", "bad", "none"}, {"true", "none", "none"},
	} {
		native := metadata{"severity": &tc.prior, "prevent_vul": &tc.enabled}
		policy := Policy{BlockSeverity: "high"}
		applied := policy.effective(native)
		if *applied["severity"] != tc.want || *applied["prevent_vul"] != "true" {
			t.Fatal(tc)
		}
	}
}

func TestPolicySnapshot(t *testing.T) {
	rule := &Policy{AutoScan: true}
	yes, no := "true", "false"
	original := metadata{"auto_scan": &no}
	live := metadata{"auto_scan": &yes, "severity": &no}
	applied := rule.effective(original)
	change, err := planPolicy(1, live, original, applied, rule, rule)
	if err != nil || len(change.Put) != 0 || len(change.Remove) != 0 || !maps.EqualFunc(change.Original, original, match) {
		t.Fatal(change, err)
	}
	for _, tc := range []struct{ live, original, applied metadata }{
		{live, nil, nil}, {live, original, nil}, {metadata{}, original, applied},
		{original, original, applied}, {live, original, original},
		{live, metadata{"other": &yes}, applied},
	} {
		if _, err := planPolicy(1, tc.live, tc.original, tc.applied, rule, nil); !errors.Is(err, errPolicy) {
			t.Fatal(tc, err)
		}
	}
	change, err = planPolicy(1, live, original, applied, rule, nil)
	if err != nil || !maps.EqualFunc(change.Put, original, match) || change.Effective != nil || len(change.Remove) != 0 {
		t.Fatal(change, err)
	}
}
