// SPDX-License-Identifier: Apache-2.0

package tag

import (
	"context"
	"fmt"
	"io"
	stdlog "log"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/bmatcuk/doublestar"
	"sigs.k8s.io/json"

	"github.com/goharbor/harbor/src/lib/errors"
	"github.com/goharbor/harbor/src/lib/log"
	"github.com/goharbor/harbor/src/lib/orm"
	"github.com/goharbor/harbor/src/lib/q"
	model "github.com/goharbor/harbor/src/pkg/tag/model/tag"
)

var protectionRules []protectionRule

type protectionRule struct {
	Repository     string `json:"repository"`
	PushedWithin   string `json:"pushed_within"`
	PulledWithin   string `json:"pulled_within"`
	KeepLast       int64  `json:"keep_last"`
	pushed, pulled time.Duration
}

// Configuration is immutable for the lifetime of Core.
func init() {
	path, enabled := os.LookupEnv("HARBOR_CONDITIONAL_IMMUTABILITY_CONFIG")
	if !enabled {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		stdlog.Fatal("cannot open conditional immutability configuration: ", err)
	}
	defer f.Close()
	protectionRules, err = readProtectionRules(f)
	if err != nil {
		stdlog.Fatal("invalid conditional immutability configuration: ", err)
	}
}

// ConditionalImmutabilityEnabled also turns on strict lookups during mutation.
func ConditionalImmutabilityEnabled() bool { return len(protectionRules) != 0 }

func readProtectionRules(r io.Reader) ([]protectionRule, error) {
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || len(data) > limit {
		return nil, fmt.Errorf("unable to read rules within 1 MiB")
	}
	var cfg struct {
		Rules []protectionRule `json:"rules"`
	}
	if issues, err := json.UnmarshalStrict(data, &cfg); err != nil || len(issues) > 0 || len(cfg.Rules) == 0 {
		return nil, fmt.Errorf("expected a nonempty strict JSON rules array")
	}
	// Permit only literal OCI repository segments, * and ? within a segment,
	// and ** as an entire segment. Reject misspelled patterns at startup.
	segment := regexp.MustCompile(`^([a-z0-9_.*?-]+)$`)
	for i := range cfg.Rules {
		rule := &cfg.Rules[i]
		if len(rule.Repository) > 255 || (rule.Repository != "**" && !strings.Contains(rule.Repository, "/")) {
			return nil, fmt.Errorf("rule %d needs a project/repository pattern", i+1)
		}
		for part := range strings.SplitSeq(rule.Repository, "/") {
			if !segment.MatchString(part) || part == "." || part == ".." || (part != "**" && strings.Contains(part, "**")) {
				return nil, fmt.Errorf("rule %d has an invalid repository pattern", i+1)
			}
		}
		if rule.PushedWithin != "" {
			rule.pushed, err = time.ParseDuration(rule.PushedWithin)
			if err != nil || rule.pushed <= 0 {
				return nil, fmt.Errorf("rule %d has invalid pushed_within", i+1)
			}
		}
		if rule.PulledWithin != "" {
			rule.pulled, err = time.ParseDuration(rule.PulledWithin)
			if err != nil || rule.pulled <= 0 {
				return nil, fmt.Errorf("rule %d has invalid pulled_within", i+1)
			}
		}
		if rule.KeepLast < 0 || rule.KeepLast > 100000 || (rule.KeepLast == 0 && rule.pushed == 0 && rule.pulled == 0) {
			return nil, fmt.Errorf("rule %d requires a condition and keep_last between 0 and 100000", i+1)
		}
	}
	return cfg.Rules, nil
}

func (c *controller) conditionallyImmutable(ctx context.Context, repository string, t *Tag, now time.Time) bool {
	var keep int64
	for _, rule := range protectionRules {
		matched, err := doublestar.Match(rule.Repository, repository)
		if err != nil {
			return true
		}
		if !matched {
			continue
		}
		if rule.pushed > 0 && (t.PushTime.IsZero() || t.PushTime.After(now.Add(-rule.pushed))) {
			return true
		}
		if rule.pulled > 0 && !t.PullTime.IsZero() && t.PullTime.After(now.Add(-rule.pulled)) {
			return true
		}
		keep = max(keep, rule.KeepLast)
	}
	if keep == 0 {
		return false
	}

	// Fetch only the Nth tag. Harbor orders by push time descending, then
	// tag ID descending. Fewer than N rows means every tag is protected.
	rows, err := c.tagMgr.List(ctx, &q.Query{
		Keywords:   q.KeyWords{"RepositoryID": t.RepositoryID},
		Sorts:      t.GetDefaultSorts(),
		PageNumber: keep,
		PageSize:   1,
	})
	if err != nil {
		log.G(ctx).Errorf("cannot determine protected tags for repository %d: %v", t.RepositoryID, err)
		return true
	}
	if len(rows) != 1 || rows[0] == nil || rows[0].RepositoryID != t.RepositoryID || rows[0].PushTime.IsZero() || t.PushTime.IsZero() {
		return true
	}
	cutoff := rows[0]
	return t.PushTime.After(cutoff.PushTime) || (t.PushTime.Equal(cutoff.PushTime) && t.ID >= cutoff.ID)
}

// Re-check the current row under the database lock, including the ordinary
// Harbor rules. A preflight check cannot protect against a simultaneous push.
func (c *controller) guardedTagWrite(ctx context.Context, id int64, write func(context.Context, *Tag) error) error {
	return orm.WithTransaction(func(ctx context.Context) error {
		o, err := orm.FromContext(ctx)
		if err != nil {
			return err
		}
		t := &Tag{Tag: model.Tag{ID: id}}
		if err = o.ReadForUpdateWithCtx(ctx, &t.Tag); err != nil {
			if missing := orm.AsNotFoundError(err, "tag %d not found", id); missing != nil {
				return missing
			}
			return err
		}
		c.populateImmutableStatus(ctx, t)
		if t.Immutable {
			return errors.New(nil).WithCode(errors.PreconditionCode).WithMessagef("the tag %s is immutable", t.Name)
		}
		return write(ctx, t)
	})(orm.SetTransactionOpNameToContext(ctx, "tx-conditional-immutability"))
}
