// SPDX-License-Identifier: Apache-2.0

package cpschema1

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/distribution/distribution/v3"
	"github.com/distribution/distribution/v3/manifest/schema2"
	"github.com/docker/libtrust"
	"github.com/opencontainers/go-digest"
)

func signedFixture(t *testing.T, plain []byte) []byte {
	t.Helper()
	key, err := libtrust.GenerateECP256PrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := libtrust.NewJSONSignature(plain)
	if err != nil {
		t.Fatal(err)
	}
	if err := envelope.Sign(key); err != nil {
		t.Fatal(err)
	}
	signed, err := envelope.PrettySignature("signatures")
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestSignedDigestAndWireBytes(t *testing.T) {
	first, second := digest.FromString("top"), digest.FromString("base")
	// Preserve noncompact whitespace as well as repeated layer references.
	plain := []byte(fmt.Sprintf(`{
  "schemaVersion": 1,
  "name": "library/test",
  "tag": "release",
  "architecture": "amd64",
  "fsLayers": [{"blobSum": "%s"}, {"blobSum": "%s"}, {"blobSum": "%s"}]
}`, first, first, second))
	wire := signedFixture(t, plain)
	var metadata Manifest
	if err := json.Unmarshal(wire, &metadata); err != nil || metadata.Architecture != "amd64" || len(metadata.FSLayers) != 3 {
		t.Fatalf("Harbor metadata = %+v, err = %v", metadata, err)
	}

	for _, media := range []string{MediaTypeSignedManifest, MediaTypeManifest, "application/json; charset=utf-8", ""} {
		t.Run(media, func(t *testing.T) {
			input := bytes.Clone(wire)
			image, desc, err := distribution.UnmarshalManifest(media, input)
			if err != nil {
				t.Fatal(err)
			}
			clear(input)
			if desc.MediaType != MediaTypeSignedManifest || desc.Size != int64(len(plain)) || desc.Digest != digest.FromBytes(plain) {
				t.Fatalf("incorrect canonical descriptor %+v", desc)
			}
			got, data, err := image.Payload()
			if err != nil || got != MediaTypeSignedManifest || !bytes.Equal(data, wire) {
				t.Fatalf("changed signed payload %q, err = %v", got, err)
			}
			refs := image.References()
			if len(refs) != 3 {
				t.Fatalf("layer count = %d", len(refs))
			}
			for n, want := range []digest.Digest{first, first, second} {
				if refs[n].Digest != want || refs[n].MediaType != MediaTypeManifestLayer || refs[n].Size != 0 {
					t.Fatalf("layer %d = %+v", n, refs[n])
				}
			}
		})
	}
}

func TestRejectMalformedLegacyManifest(t *testing.T) {
	for name, data := range map[string][]byte{
		"invalid JSON":     []byte("{"),
		"unsigned":         []byte(`{"schemaVersion":1}`),
		"empty signatures": []byte(`{"schemaVersion":1,"signatures":[]}`),
		"invalid envelope": []byte(`{"signatures":[{"protected":"!"}]}`),
		"schema mismatch":  signedFixture(t, []byte(`{"schemaVersion":2}`)),
		"invalid layer":    signedFixture(t, []byte(`{"schemaVersion":1,"fsLayers":[{"blobSum":"invalid"}]}`)),
	} {
		t.Run(name, func(t *testing.T) {
			image, desc, err := distribution.UnmarshalManifest(MediaTypeSignedManifest, data)
			if err == nil || image != nil || desc.Digest != "" {
				t.Fatalf("invalid manifest accepted: %+v", desc)
			}
		})
	}
}

func TestModernManifestKeepsItsDecoder(t *testing.T) {
	wire := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json","layers":[]}`)
	image, desc, err := distribution.UnmarshalManifest(schema2.MediaTypeManifest, wire)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := image.(*schema2.DeserializedManifest); !ok || desc.Digest != digest.FromBytes(wire) {
		t.Fatalf("unexpected schema 2 decoder %T, descriptor %+v", image, desc)
	}
}
