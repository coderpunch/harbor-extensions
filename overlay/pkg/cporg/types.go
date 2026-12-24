// SPDX-License-Identifier: Apache-2.0

// Package cporg manages private Harbor projects in disjoint organizations.
package cporg

import (
	"errors"
	"math"
	"regexp"
	"strconv"
	"strings"

	"github.com/goharbor/harbor/src/common"
	"github.com/goharbor/harbor/src/pkg/quota/types"
)

type Actor struct {
	UserID        int
	Username      string
	SystemAdmin   bool
	ExternalAdmin bool
}

type Project struct {
	ProjectID int    `json:"project_id"`
	Name      string `json:"name"`
	QuotaGiB  int64  `json:"quota_gib"`
}

type Member struct {
	UserID   int    `json:"user_id"`
	Username string `json:"username"`
	Role     string `json:"role"`
}

type Organization struct {
	Name      string    `json:"name"`
	Revision  string    `json:"revision"`
	BudgetGiB int64     `json:"budget_gib"`
	Projects  []Project `json:"projects"`
	Members   []Member  `json:"members"`
	Policy    *Policy   `json:"policy,omitempty"`
}

type Change struct {
	Action       string       `json:"action"`
	Organization Organization `json:"organization"`
}

type View struct {
	SystemAdmin     bool           `json:"system_admin"`
	PolicySupported bool           `json:"policy_supported"`
	Writable        bool           `json:"writable"`
	Organizations   []Organization `json:"organizations"`
}

const gib = int64(1 << 30)
const maxProjectGiB = int64(types.MaxLimitedValue) / gib

var (
	slug  = regexp.MustCompile("^[a-z][a-z0-9-]{0,62}$")
	roles = map[string]int{
		"none":          0,
		"admin":         common.RoleProjectAdmin,
		"developer":     common.RoleDeveloper,
		"guest":         common.RoleGuest,
		"limited_guest": common.RoleLimitedGuest,
	}
	errForbidden = errors.New("organization administrator access required for this operation")
	errConflict  = errors.New("organization changed or no longer exists, refresh and retry")
	errProject   = errors.New("project unavailable, already assigned or ineligible for organization management")
	errAccount   = errors.New("members must be active non-system Harbor accounts with matching IDs and usernames")
	errUsage     = errors.New("project quota missing or allocation below current usage")
	errPolicy    = errors.New("inherited project policy drift detected, reconcile native settings before retrying")
	errDrift     = errors.New("managed project no longer matches its recorded permissions or quota")
)

func (c Change) validate() error {
	o := c.Organization
	rev, err := strconv.ParseInt(o.Revision, 10, 64)
	if !slug.MatchString(o.Name) || err != nil || rev < 0 || strconv.FormatInt(rev, 10) != o.Revision {
		return errors.New("invalid organization name or revision")
	}
	if c.Action == "delete" {
		if rev == 0 || o.Policy != nil || o.BudgetGiB != 0 || len(o.Projects) != 0 || len(o.Members) != 0 {
			return errors.New("delete expects only the name and existing revision")
		}
		return nil
	}
	if o.Policy != nil {
		switch o.Policy.BlockSeverity {
		case "", "low", "medium", "high", "critical":
		default:
			return errors.New("block_severity must be low, medium, high, critical or empty")
		}
	}
	if c.Action != "save" || o.BudgetGiB < 1 || o.BudgetGiB > 100*maxProjectGiB {
		return errors.New("save requires a positive storage budget in whole GiB")
	}
	if o.Projects == nil || o.Members == nil || len(o.Projects) > 100 || len(o.Members) > 100 {
		return errors.New("supply projects and members arrays of at most 100 entries each")
	}
	remaining := o.BudgetGiB
	projects := map[int]bool{}
	for _, p := range o.Projects {
		if !validIdentity(p.ProjectID, p.Name) || projects[p.ProjectID] {
			return errors.New("invalid or duplicate project")
		}
		if p.QuotaGiB < 1 || p.QuotaGiB > maxProjectGiB || p.QuotaGiB > remaining {
			return errors.New("project allocations must be positive and fit within the organization budget")
		}
		projects[p.ProjectID] = true
		remaining -= p.QuotaGiB
	}
	members := map[int]bool{}
	for _, m := range o.Members {
		if _, ok := roles[m.Role]; !ok || !validIdentity(m.UserID, m.Username) || members[m.UserID] {
			return errors.New("invalid or duplicate member or unsupported role")
		}
		members[m.UserID] = true
	}
	return nil
}

func validIdentity(id int, name string) bool {
	return id > 0 && id <= math.MaxInt32 && len(name) <= 1020 && strings.TrimSpace(name) != "" && !strings.ContainsRune(name, 0)
}

// Delegates may redistribute a fixed budget and change non-admin roles on the
// approved roster. They cannot move a project, replace a user or appoint peers.
func delegatedChange(old, next Organization) bool {
	if next.Policy != nil && (old.Policy == nil || *old.Policy != *next.Policy) {
		return false
	}
	if old.Name != next.Name || old.BudgetGiB != next.BudgetGiB || len(old.Projects) != len(next.Projects) || len(old.Members) != len(next.Members) {
		return false
	}
	projects := map[int]string{}
	for _, p := range old.Projects {
		projects[p.ProjectID] = p.Name
	}
	for _, p := range next.Projects {
		if projects[p.ProjectID] != p.Name {
			return false
		}
	}
	members := map[int]Member{}
	for _, m := range old.Members {
		members[m.UserID] = m
	}
	for _, m := range next.Members {
		prev, ok := members[m.UserID]
		if !ok || prev.Username != m.Username || (prev.Role == "admin") != (m.Role == "admin") {
			return false
		}
	}
	return true
}
