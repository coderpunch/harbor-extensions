// SPDX-License-Identifier: Apache-2.0

package immutable

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/controller/artifact"
	"github.com/goharbor/harbor/src/controller/tag"
	"github.com/goharbor/harbor/src/lib"
	"github.com/goharbor/harbor/src/lib/errors"
	model "github.com/goharbor/harbor/src/pkg/tag/model/tag"
	mockart "github.com/goharbor/harbor/src/testing/controller/artifact"
)

func TestConditionalPush(t *testing.T) {
	old := artifact.Ctl
	t.Cleanup(func() { artifact.Ctl = old })
	for _, tc := range []struct {
		name   string
		result *artifact.Artifact
		err    error
		allow  bool
	}{
		{"first push", nil, errors.NotFoundError(nil), true},
		{"lookup failure", nil, fmt.Errorf("temporary failure"), !tag.ConditionalImmutabilityEnabled()},
		{"missing tag list", &artifact.Artifact{}, nil, !tag.ConditionalImmutabilityEnabled()},
		{"protected", &artifact.Artifact{Tags: []*tag.Tag{{Tag: model.Tag{Name: "v1"}, Immutable: true}}}, nil, false},
		{"mutable", &artifact.Artifact{Tags: []*tag.Tag{{Tag: model.Tag{Name: "v1"}}}}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := mockart.NewController(t)
			artifact.Ctl = m
			m.On("GetByReference", mock.Anything, "prod/app", "v1", &artifact.Option{WithTag: true, TagOption: &tag.Option{WithImmutableStatus: true}}).Return(tc.result, tc.err).Once()
			req := httptest.NewRequest(http.MethodPut, "/v2/prod/app/manifests/v1", nil)
			req = req.WithContext(lib.WithArtifactInfo(req.Context(), lib.ArtifactInfo{Repository: "prod/app", Tag: "v1"}))
			err := handlePush(req)
			if tc.allow {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}
