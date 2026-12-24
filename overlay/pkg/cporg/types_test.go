// SPDX-License-Identifier: Apache-2.0

package cporg

import (
	"math"
	"testing"
)

func exampleChange() Change {
	return Change{Action: "save", Organization: Organization{
		Name: "west-2", Revision: "7", BudgetGiB: 3,
		Projects: []Project{{ProjectID: 7, Name: "backend", QuotaGiB: 1}, {ProjectID: 8, Name: "frontend", QuotaGiB: 2}},
		Members:  []Member{{3, "alice", "admin"}, {4, "bob", "none"}},
	}}
}

func TestValidation(t *testing.T) {
	if err := exampleChange().validate(); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Organization){
		func(o *Organization) { o.Name = "West" },
		func(o *Organization) { o.Revision = "00" },
		func(o *Organization) { o.Revision = "-1" },
		func(o *Organization) { o.Revision = "9223372036854775808" },
		func(o *Organization) { o.BudgetGiB = 0 },
		func(o *Organization) { o.BudgetGiB = 2 },
		func(o *Organization) { o.BudgetGiB = math.MaxInt64 },
		func(o *Organization) { o.Projects = nil },
		func(o *Organization) { o.Members = nil },
		func(o *Organization) { o.Projects[1].QuotaGiB = -1 },
		func(o *Organization) { o.Projects[1].QuotaGiB = maxProjectGiB + 1; o.BudgetGiB = 2 * maxProjectGiB },
		func(o *Organization) { o.Projects[1].ProjectID = 7 },
		func(o *Organization) { o.Projects[1].Name = " " },
		func(o *Organization) { o.Members[1].UserID = 3 },
		func(o *Organization) { o.Members[1].UserID = 0 },
		func(o *Organization) { o.Members[1].Username = "a\x00b" },
		func(o *Organization) { o.Members[1].Role = "sysadmin" },
	} {
		c := exampleChange()
		change(&c.Organization)
		if c.validate() == nil {
			t.Errorf("accepted %+v", c)
		}
	}
	for _, role := range []string{"guest", "developer", "limited_guest", "none", "admin"} {
		c := exampleChange()
		c.Organization.Members[1].Role = role
		if err := c.validate(); err != nil {
			t.Error(role, err)
		}
	}
	c := exampleChange()
	c.Action = "delete"
	if c.validate() == nil {
		t.Fatal("ambiguous deletion")
	}
	c.Organization = Organization{Name: "west-2", Revision: "7"}
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	c.Organization.Revision = "0"
	if c.validate() == nil {
		t.Error("deleting an unknown revision")
	}
}

func TestDelegation(t *testing.T) {
	old := exampleChange().Organization
	next := exampleChange().Organization
	next.Projects[0].QuotaGiB = 2
	next.Projects[1].QuotaGiB = 1
	next.Projects[0], next.Projects[1] = next.Projects[1], next.Projects[0]
	next.Members[1].Role = "developer"
	next.Members[0], next.Members[1] = next.Members[1], next.Members[0]
	if !delegatedChange(old, next) {
		t.Fatal("approved redistribution rejected")
	}
	for _, change := range []func(*Organization){
		func(o *Organization) { o.Name = "east" },
		func(o *Organization) { o.BudgetGiB++ },
		func(o *Organization) { o.Projects[0].ProjectID = 9 },
		func(o *Organization) { o.Projects[1].Name = "other" },
		func(o *Organization) { o.Projects = o.Projects[:1] },
		func(o *Organization) { o.Members[1].UserID = 5 },
		func(o *Organization) { o.Members[1].Username = "other" },
		func(o *Organization) { o.Members[1].Role = "admin" },
		func(o *Organization) { o.Members[0].Role = "guest" },
		func(o *Organization) { o.Members = append(o.Members, Member{6, "eve", "guest"}) },
	} {
		next := exampleChange().Organization
		change(&next)
		if delegatedChange(old, next) {
			t.Errorf("authorized %+v", next)
		}
	}
}
