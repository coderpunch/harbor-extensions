// SPDX-License-Identifier: Apache-2.0

// Package cporg manages private Harbor projects in disjoint organizations.
package cporg

import (
	"errors"
	"math"
	"regexp"
	"slices"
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
	ProjectID          int    `json:"project_id"`
	Name               string `json:"name"`
	QuotaGiB           int64  `json:"quota_gib"`
	ProxyRegistryID    *int   `json:"proxy_registry_id,omitempty"`
	AllowProjectRobots *bool  `json:"allow_project_robots,omitempty"`
}

func (p Project) allowsRobots() bool {
	return p.AllowProjectRobots != nil && *p.AllowProjectRobots
}

type Member struct {
	UserID   int    `json:"user_id"`
	Username string `json:"username"`
	Role     string `json:"role"`
}

// Group names are unique in Harbor. Pin the ID and source too, so that
// replacing a group under the same name cannot inherit its grants.
type Group struct {
	GroupID   int    `json:"group_id"`
	GroupName string `json:"group_name"`
	GroupType int    `json:"group_type"`
	Role      string `json:"role"`
}

type Organization struct {
	Name      string    `json:"name"`
	Revision  string    `json:"revision"`
	BudgetGiB int64     `json:"budget_gib"`
	Projects  []Project `json:"projects"`
	Members   []Member  `json:"members"`
	Groups    []Group   `json:"groups,omitempty"`
	Policy    *Policy   `json:"policy,omitempty"`
}

type Change struct {
	Action       string       `json:"action"`
	Organization Organization `json:"organization"`
}

type View struct {
	SystemAdmin         bool           `json:"system_admin"`
	PolicySupported     bool           `json:"policy_supported"`
	ProxySupported      bool           `json:"proxy_supported"`
	PrincipalsSupported bool           `json:"principals_supported"`
	Writable            bool           `json:"writable"`
	Organizations       []Organization `json:"organizations"`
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
	errGroup     = errors.New("groups must match existing Harbor group IDs, names and types")
	errRobots    = errors.New("remove project robots before disabling robot access, releasing a project or deleting an organization")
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
		if rev == 0 || o.Policy != nil || o.BudgetGiB != 0 || len(o.Projects) != 0 || len(o.Members) != 0 || o.Groups != nil {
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
		if id := p.ProxyRegistryID; id != nil && (*id <= 0 || *id > math.MaxInt32) {
			return errors.New("proxy_registry_id must be a positive Harbor registry ID")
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
	if len(o.Groups) > 100 {
		return errors.New("supply at most 100 groups")
	}
	ids, names := map[int]bool{}, map[string]bool{}
	for _, g := range o.Groups {
		if _, ok := roles[g.Role]; !ok || g.Role == "admin" || !validIdentity(g.GroupID, g.GroupName) || ids[g.GroupID] || names[g.GroupName] {
			return errors.New("invalid or duplicate group or unsupported group role")
		}
		switch g.GroupType {
		case common.LDAPGroupType, common.HTTPGroupType, common.OIDCGroupType:
		default:
			return errors.New("group_type must identify an LDAP, HTTP or OIDC group")
		}
		ids[g.GroupID], names[g.GroupName] = true, true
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
	if next.Groups != nil {
		if len(next.Groups) != len(old.Groups) {
			return false
		}
		groups := map[int]Group{}
		for _, g := range old.Groups {
			groups[g.GroupID] = g
		}
		for _, g := range next.Groups {
			if groups[g.GroupID] != g {
				return false
			}
		}
	}
	projects := map[int]Project{}
	for _, p := range old.Projects {
		projects[p.ProjectID] = p
	}
	for _, p := range next.Projects {
		prev := projects[p.ProjectID]
		if p.ProxyRegistryID != nil && (prev.ProxyRegistryID == nil || *p.ProxyRegistryID != *prev.ProxyRegistryID) {
			return false
		}
		if prev.Name != p.Name || (p.AllowProjectRobots != nil && p.allowsRobots() != prev.allowsRobots()) {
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

// An older editor can still redistribute quotas without clearing a roster
// or silently turning off native robot management. Only an explicit [] or
// false can request these changes. Keep false absent from stored state.
func (o *Organization) preservePrincipals(old *Organization) {
	o.Projects = slices.Clone(o.Projects)
	allowed := map[int]bool{}
	proxies := map[int]*int{}
	if old != nil {
		if o.Groups == nil {
			o.Groups = old.Groups
		}
		for _, p := range old.Projects {
			allowed[p.ProjectID] = p.allowsRobots()
			proxies[p.ProjectID] = p.ProxyRegistryID
		}
	}
	for i := range o.Projects {
		p := &o.Projects[i]
		if p.ProxyRegistryID == nil {
			p.ProxyRegistryID = proxies[p.ProjectID]
		}
		if p.AllowProjectRobots == nil && allowed[p.ProjectID] {
			on := true
			p.AllowProjectRobots = &on
		} else if !p.allowsRobots() {
			p.AllowProjectRobots = nil
		}
	}
}
