// SPDX-License-Identifier: Apache-2.0

// Package cpschema1 keeps Harbor's read path for historical Docker manifests
// after the registry client moved to Distribution v3.
package cpschema1

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/distribution/distribution/v3"
	"github.com/docker/libtrust"
	"github.com/opencontainers/go-digest"
	oci "github.com/opencontainers/image-spec/specs-go/v1"
)

const (
	MediaTypeManifest       = "application/vnd.docker.distribution.manifest.v1+json"
	MediaTypeSignedManifest = "application/vnd.docker.distribution.manifest.v1+prettyjws"
	MediaTypeManifestLayer  = "application/vnd.docker.container.image.rootfs.diff+x-gtar"
)

// Manifest projects only the fields used by Harbor's blob and image processors.
type Manifest struct {
	SchemaVersion int    `json:"schemaVersion"`
	Architecture  string `json:"architecture"`
	FSLayers      []struct {
		BlobSum digest.Digest `json:"blobSum"`
	} `json:"fsLayers"`
}

func init() {
	// Historical registries may omit Content-Type or return application/json.
	for _, media := range []string{MediaTypeSignedManifest, "application/json", ""} {
		if err := distribution.RegisterManifestSchema(media, unmarshal); err != nil {
			panic(err)
		}
	}
}

type signedManifest struct {
	wire []byte
	refs []oci.Descriptor
}

func (m *signedManifest) References() []oci.Descriptor {
	return append([]oci.Descriptor(nil), m.refs...)
}

func (m *signedManifest) Payload() (string, []byte, error) {
	return MediaTypeSignedManifest, bytes.Clone(m.wire), nil
}

// canonicalPayload recovers the exact pre-signature bytes used by Docker
// for the content digest. Signature parsing never grants trust in the signer.
func canonicalPayload(wire []byte) (content []byte, err error) {
	// Legacy libtrust uses header-supplied offsets. Treat any out-of-range
	// slice in that parser as a malformed envelope.
	defer func() {
		if recover() != nil {
			content, err = nil, errors.New("invalid schema 1 envelope")
		}
	}()
	envelope, err := libtrust.ParsePrettySignature(wire, "signatures")
	if err != nil {
		return nil, err
	}
	return envelope.Payload()
}

func unmarshal(wire []byte) (distribution.Manifest, oci.Descriptor, error) {
	content, err := canonicalPayload(wire)
	if err != nil {
		return nil, oci.Descriptor{}, err
	}
	var manifest Manifest
	if err := json.Unmarshal(content, &manifest); err != nil {
		return nil, oci.Descriptor{}, err
	}
	if manifest.SchemaVersion != 1 {
		return nil, oci.Descriptor{}, fmt.Errorf("expected schema 1, got %d", manifest.SchemaVersion)
	}
	refs := make([]oci.Descriptor, len(manifest.FSLayers))
	for i, layer := range manifest.FSLayers {
		if err := layer.BlobSum.Validate(); err != nil {
			return nil, oci.Descriptor{}, fmt.Errorf("invalid schema 1 layer %d: %w", i, err)
		}
		refs[i] = oci.Descriptor{Digest: layer.BlobSum, MediaType: MediaTypeManifestLayer}
	}
	return &signedManifest{wire: bytes.Clone(wire), refs: refs}, oci.Descriptor{
		MediaType: MediaTypeSignedManifest,
		Size:      int64(len(content)),
		Digest:    digest.FromBytes(content),
	}, nil
}
