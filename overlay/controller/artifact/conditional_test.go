// SPDX-License-Identifier: Apache-2.0

package artifact

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/controller/tag"
	"github.com/goharbor/harbor/src/pkg/artifact"
	tagmock "github.com/goharbor/harbor/src/testing/controller/tag"
	accessorymock "github.com/goharbor/harbor/src/testing/pkg/accessory"
	artmock "github.com/goharbor/harbor/src/testing/pkg/artifact"
	labelmock "github.com/goharbor/harbor/src/testing/pkg/label"
)

func TestConditionalDeleteArtifact(t *testing.T) {
	if !tag.ConditionalImmutabilityEnabled() {
		t.Skip("only applies to strict delete lookups")
	}
	tags := &tagmock.FakeController{}
	arts := artmock.NewManager(t)
	labels := &labelmock.Manager{}
	accs := &accessorymock.Manager{}
	c := controller{tagCtl: tags, artMgr: arts, labelMgr: labels, accessoryMgr: accs}
	failure := fmt.Errorf("failed to fetch tags")
	arts.On("Get", mock.Anything, int64(8)).Return(&artifact.Artifact{ID: 8, RepositoryID: 3, RepositoryName: "prod/app"}, nil).Once()
	accs.On("List", mock.Anything, mock.Anything).Return(nil, nil).Once()
	labels.On("ListByArtifact", mock.Anything, int64(8)).Return(nil, nil).Once()
	tags.On("List").Return(nil, failure).Once()
	err := c.deleteDeeply(t.Context(), 8, true, false)
	require.ErrorIs(t, err, failure)
	tags.AssertExpectations(t)
}
