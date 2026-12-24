// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/distribution/distribution/v3"
	"github.com/distribution/distribution/v3/manifest/manifestlist"
	"github.com/opencontainers/go-digest"
	v1 "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/controller/artifact"
	"github.com/goharbor/harbor/src/lib"
)

type indexLocal struct {
	localInterface
	lookup func(context.Context, lib.ArtifactInfo) (*artifact.Artifact, error)
}

func (l indexLocal) GetManifest(ctx context.Context, art lib.ArtifactInfo) (*artifact.Artifact, error) {
	return l.lookup(ctx, art)
}

func TestDistributionIndexCache(t *testing.T) {
	const repo = "proxy/library/sample"
	ctx := t.Context()
	for _, media := range []string{v1.MediaTypeImageIndex, manifestlist.MediaTypeManifestList} {
		t.Run(media, func(t *testing.T) {
			descriptors := []v1.Descriptor{
				{MediaType: v1.MediaTypeImageManifest, Digest: digest.FromString("one"), Size: 7, Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}},
				{MediaType: v1.MediaTypeImageManifest, Digest: digest.FromString("two"), Size: 9, Platform: &v1.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}, Annotations: map[string]string{"build": "release"}},
			}
			index := v1.Index{MediaType: media, Manifests: descriptors}
			index.SchemaVersion = 2
			if media == v1.MediaTypeImageIndex {
				index.Subject = &v1.Descriptor{MediaType: v1.MediaTypeImageManifest, Digest: digest.FromString("subject"), Size: 4}
				index.ArtifactType = "application/vnd.example.index"
				index.Annotations = map[string]string{"release": "test"}
			}
			wire, err := json.MarshalIndent(index, "", "  ")
			require.NoError(t, err)
			original, _, err := distribution.UnmarshalManifest(media, wire)
			require.NoError(t, err)
			denied := errors.New("lookup denied")
			for _, scenario := range []string{"all", "partial", "empty", "denied"} {
				t.Run(scenario, func(t *testing.T) {
					calls := 0
					cache := ManifestListCache{local: indexLocal{lookup: func(got context.Context, art lib.ArtifactInfo) (*artifact.Artifact, error) {
						require.Same(t, ctx, got)
						require.Equal(t, repo, art.Repository)
						require.Equal(t, descriptors[calls].Digest.String(), art.Digest)
						calls++
						if scenario == "denied" && calls == 2 {
							return nil, denied
						}
						if scenario == "empty" || (scenario == "partial" && calls == 1) {
							return nil, nil
						}
						return &artifact.Artifact{}, nil
					}}}
					got, err := cache.updateManifestList(ctx, repo, original)
					require.Equal(t, 2, calls)
					if scenario == "denied" {
						require.ErrorIs(t, err, denied)
						require.Nil(t, got)
						return
					}
					require.NoError(t, err)
					contentType, body, err := got.Payload()
					require.NoError(t, err)
					require.Equal(t, media, contentType)
					if scenario == "all" {
						require.True(t, bytes.Equal(wire, body), "intact wire payload changed")
						return
					}
					expected := index
					expected.Manifests = descriptors[1:]
					if scenario == "empty" {
						expected.Manifests = []v1.Descriptor{}
					}
					var decoded v1.Index
					require.NoError(t, json.Unmarshal(body, &decoded))
					require.Equal(t, expected, decoded)
					require.Equal(t, expected.Manifests, got.References())
				})
			}
		})
	}
}
