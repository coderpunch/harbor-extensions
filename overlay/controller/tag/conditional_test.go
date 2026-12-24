// SPDX-License-Identifier: Apache-2.0

package tag

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	beego "github.com/beego/beego/v2/client/orm"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/lib/errors"
	"github.com/goharbor/harbor/src/lib/orm"
	"github.com/goharbor/harbor/src/lib/q"
	"github.com/goharbor/harbor/src/pkg/artifact"
	model "github.com/goharbor/harbor/src/pkg/tag/model/tag"
	ormtest "github.com/goharbor/harbor/src/testing/lib/orm"
	artmock "github.com/goharbor/harbor/src/testing/pkg/artifact"
	"github.com/goharbor/harbor/src/testing/pkg/immutable"
	repomock "github.com/goharbor/harbor/src/testing/pkg/repository"
	tagmock "github.com/goharbor/harbor/src/testing/pkg/tag"
)

func setProtection(t *testing.T, raw string) {
	t.Helper()
	old := protectionRules
	t.Cleanup(func() { protectionRules = old })
	rules, err := readProtectionRules(strings.NewReader(raw))
	require.NoError(t, err)
	protectionRules = rules
}

func TestConditionalConfig(t *testing.T) {
	for _, raw := range []string{
		`{}`, `{"rules":[]}`, `{"rules":[{"repository":"**","bogus":2}]}`,
		`{"rules":[{"repository":"**","keep_last":1,"keep_last":2}]}`,
		`{"rules":[{"repository":"**","keep_last":1}]}{}`,
		`{"rules":[{"repository":"project/**","keep_last":-2}]}`,
		`{"rules":[{"repository":"project/**","keep_last":100001}]}`,
		`{"rules":[{"repository":"project/**"}]}`,
		`{"rules":[{"repository":"project/**","pushed_within":"-1h"}]}`,
		`{"rules":[{"repository":"project/**","pulled_within":"10days"}]}`,
		`{"rules":[{"repository":"project/[" ,"keep_last":4}]}`,
		`{"rules":[{"repository":"project//app","keep_last":4}]}`,
		`{"rules":[{"keep_last":4}]}`,
	} {
		_, err := readProtectionRules(strings.NewReader(raw))
		require.Error(t, err, raw)
	}
}

func TestConditionalWindows(t *testing.T) {
	setProtection(t, `{"rules":[{"repository":"prod/**","pushed_within":"1h"},{"repository":"prod/team/*","pulled_within":"72h"}]}`)
	c := &controller{}
	now := time.Unix(1800000000, 0)
	for _, tc := range []struct {
		repo       string
		push, pull time.Time
		want       bool
	}{
		{"prod/team/app", now.Add(-time.Minute), time.Time{}, true},
		{"prod/app", now.Add(-time.Minute), time.Time{}, true},
		{"prod/team/app", now.Add(-time.Hour), time.Time{}, false},
		{"prod/team/app", now.Add(-time.Hour), now.Add(-time.Minute), true},
		{"prod/team/app", now.Add(-time.Hour), now.Add(-72 * time.Hour), false},
		{"prod/other/app", now.Add(-time.Hour), now, false},
		{"prod/team/more/app", now.Add(-time.Hour), now, false},
		{"dev/team/app", now, now, false},
		{"prod/app", time.Time{}, time.Time{}, true},
	} {
		row := &Tag{Tag: model.Tag{PushTime: tc.push, PullTime: tc.pull}}
		require.Equal(t, tc.want, c.conditionallyImmutable(t.Context(), tc.repo, row, now), tc.repo)
	}
}

func TestConditionalRank(t *testing.T) {
	setProtection(t, `{"rules":[{"repository":"**","keep_last":2},{"repository":"prod/app","keep_last":5}]}`)
	at := time.Unix(1800000000, 0)
	nth := []*model.Tag{{RepositoryID: 3, ID: 40, PushTime: at}}
	for _, tc := range []struct {
		name string
		at   time.Time
		id   int64
		rows []*model.Tag
		err  error
		want bool
	}{
		{"below", at.Add(-time.Minute), 45, nth, nil, false},
		{"above", at.Add(time.Minute), 33, nth, nil, true},
		{"cutoff", at, 40, nth, nil, true},
		{"ties sorted by ID", at, 39, nth, nil, false},
		{"smaller repository", at, 2, nil, nil, true},
		{"lookup failed", at, 2, nil, fmt.Errorf("lookup failed"), true},
		{"wrong repository", at, 2, []*model.Tag{{RepositoryID: 4, ID: 40, PushTime: at}}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := tagmock.NewManager(t)
			row := &Tag{Tag: model.Tag{RepositoryID: 3, ID: tc.id, PushTime: tc.at}}
			m.On("List", mock.Anything, &q.Query{Keywords: q.KeyWords{"RepositoryID": int64(3)},
				PageNumber: 5, PageSize: 1, Sorts: []*q.Sort{q.NewSort("PushTime", true), q.NewSort("ID", true)}}).Return(tc.rows, tc.err).Once()
			c := &controller{tagMgr: m}
			require.Equal(t, tc.want, c.conditionallyImmutable(t.Context(), "prod/app", row, at))
		})
	}
}

type lockedDB struct {
	ormtest.FakeOrmer
	tx *lockedTx
}

func (db *lockedDB) Begin() (beego.TxOrmer, error) { return db.tx, nil }

type lockedTx struct {
	ormtest.FakeTxOrmer
	row   model.Tag
	reads int
	err   error
}

func (tx *lockedTx) ReadForUpdateWithCtx(_ context.Context, v any, _ ...string) error {
	row := v.(*model.Tag)
	tx.reads++
	if row.ID != tx.row.ID {
		return beego.ErrNoRows
	}
	*row = tx.row
	return tx.err
}

func TestConditionalWrites(t *testing.T) {
	setProtection(t, `{"rules":[{"repository":"prod/**","pushed_within":"1h"}]}`)
	dbErr := fmt.Errorf("unavailable")
	for _, tc := range []struct {
		name                           string
		protected, native              bool
		lookupErr, matcherErr, lockErr error
		allow                          bool
	}{
		{"recent", true, false, nil, nil, nil, false},
		{"expired", false, false, nil, nil, nil, true},
		{"native overrides", false, true, nil, nil, nil, false},
		{"artifact failure", false, false, dbErr, nil, nil, false},
		{"rule failure", false, false, nil, dbErr, nil, false},
		{"lock failure", false, false, nil, nil, dbErr, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tags := tagmock.NewManager(t)
			arts := artmock.NewManager(t)
			rules := immutable.NewFakeMatcher(t)
			repos := repomock.NewManager(t)
			c := &controller{tagMgr: tags, artMgr: arts, immutableMtr: rules, repoMgr: repos}
			row := model.Tag{ID: 44, Name: "latest", RepositoryID: 3, ArtifactID: 8, PushTime: time.Now().Add(-2 * time.Hour)}
			tx := &lockedTx{row: row, err: tc.lockErr}
			ctx := orm.NewContext(t.Context(), &lockedDB{tx: tx})
			// A concurrent writer can refresh the tag after the initial lookup.
			if tc.protected {
				tx.row.PushTime = time.Now()
			}
			if tc.lockErr == nil {
				arts.On("Get", mock.Anything, int64(8)).Return(&artifact.Artifact{ID: 8, ProjectID: 2, RepositoryID: 3, RepositoryName: "prod/app"}, tc.lookupErr).Times(2)
				if tc.lookupErr == nil {
					rules.On("Match", mock.Anything, int64(2), mock.Anything).Return(tc.native, tc.matcherErr).Times(2)
				}
			}
			if tc.allow {
				tags.On("Update", mock.Anything, mock.Anything, "ArtifactID", "PushTime").Return(nil).Once()
				tags.On("Delete", mock.Anything, int64(44)).Return(nil).Once()
				repos.On("Touch", mock.Anything, int64(3)).Return(nil).Once()
			}
			update := c.Update(ctx, &Tag{Tag: row}, "ArtifactID", "PushTime")
			del := c.DeleteTags(ctx, []int64{44})
			for _, err := range []error{update, del} {
				if tc.allow {
					require.NoError(t, err)
				} else if tc.lockErr != nil {
					require.ErrorIs(t, err, tc.lockErr)
				} else {
					require.True(t, errors.IsErr(err, errors.PreconditionCode))
				}
			}
			tags.On("Update", mock.Anything, mock.Anything, "PullTime").Return(nil).Once()
			require.NoError(t, c.Update(ctx, &Tag{Tag: row}, "PullTime"))
			require.Equal(t, 2, tx.reads)
		})
	}
}

// The status reported to the API and the decision on retag must agree.
func TestConditionalEnsureAndStatus(t *testing.T) {
	setProtection(t, `{"rules":[{"repository":"prod/**","pulled_within":"1h"}]}`)
	tags := tagmock.NewManager(t)
	arts := artmock.NewManager(t)
	rules := immutable.NewFakeMatcher(t)
	c := &controller{tagMgr: tags, artMgr: arts, immutableMtr: rules}
	existing := &model.Tag{ID: 44, Name: "v1", RepositoryID: 3, ArtifactID: 8, PullTime: time.Now()}
	tags.On("List", mock.Anything, mock.Anything).Return([]*model.Tag{existing}, nil).Times(2)
	arts.On("Get", mock.Anything, int64(8)).Return(&artifact.Artifact{ID: 8, ProjectID: 2, RepositoryID: 3, RepositoryName: "prod/app"}, nil).Times(2)
	rules.On("Match", mock.Anything, int64(2), mock.Anything).Return(false, nil).Times(2)
	list, err := c.List(t.Context(), q.New(q.KeyWords{"RepositoryID": int64(3)}), &Option{WithImmutableStatus: true})
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.True(t, list[0].Immutable)
	_, err = c.Ensure(t.Context(), 3, 9, "v1")
	require.True(t, errors.IsErr(err, errors.PreconditionCode))
}
