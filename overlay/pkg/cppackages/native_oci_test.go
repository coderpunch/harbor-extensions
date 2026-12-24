// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"bytes"
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/distribution/distribution/v3"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/opencontainers/go-digest"
	oci "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"

	controller "github.com/goharbor/harbor/src/controller/artifact"
	"github.com/goharbor/harbor/src/controller/artifact/processor"
	"github.com/goharbor/harbor/src/pkg/artifact"
	harborregistry "github.com/goharbor/harbor/src/pkg/registry"
)

const testOCIRepo = "demo/cp-packages/npm"

func registryFixture(t *testing.T, h http.Handler) *registryClient {
	t.Helper()
	const auth = "Basic Zm9vOmJhcg=="
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != auth || r.Header.Get("Cookie") != "" || !strings.HasPrefix(r.URL.Path, "/v2/"+testOCIRepo+"/") {
			t.Error("request left its authorized repository or credentials changed")
			w.WriteHeader(403)
			return
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(s.Close)
	base, err := url.Parse(s.URL + "/")
	require.NoError(t, err)
	return &registryClient{base: base, authorization: auth, transport: s.Client().Transport}
}

func TestOCIRegistryRoundTrip(t *testing.T) {
	c := registryFixture(t, registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	store := nativeStore{registry: c, repo: testOCIRepo}
	ctx := t.Context()
	const path = "@scope/example/-/example-1.0.0.tgz"
	_, err := store.Load(ctx, path, maxUpload)
	require.ErrorIs(t, err, errMissing)
	content := bytes.Repeat([]byte{0, 1, 2, 3, 95, 220, 255}, 50023)
	require.NoError(t, store.Save(ctx, path, content, false))
	got, err := store.Load(ctx, path, maxUpload)
	require.NoError(t, err)
	require.Equal(t, content, got)
	require.NoError(t, store.Save(ctx, path, content, false))
	require.ErrorIs(t, store.Save(ctx, path, []byte("replacement"), false), errConflict)
	_, err = c.lookup(ctx, testOCIRepo, objectTag(path), "unrelated")
	require.ErrorIs(t, err, errPackageContent)
	require.NoError(t, store.Save(ctx, "empty", nil, false))
	got, err = store.Load(ctx, "empty", 0)
	require.NoError(t, err)
	require.Empty(t, got)
	for _, revision := range []string{"one", "two"} {
		require.NoError(t, store.Save(ctx, ".meta/index", []byte(revision), true))
		got, err = store.Load(ctx, ".meta/index", 50)
		require.NoError(t, err)
		require.Equal(t, revision, string(got))
	}
}

func TestOCIPinnedUploadLocation(t *testing.T) {
	base, _ := url.Parse("https://core.test:443/")
	c := &registryClient{base: base}
	const prefix = "/v2/demo/cp-packages/npm/blobs/uploads/"
	for _, origin := range []string{"", "https://core.test:443"} {
		p, q, err := c.uploadTarget(prefix, origin+prefix+"abc-123?_state=foo%3D")
		require.NoError(t, err)
		require.Equal(t, prefix+"abc-123", p)
		require.Equal(t, "foo=", q.Get("_state"))
	}
	for _, loc := range []string{
		"", prefix + "..", prefix + "a/../b", prefix + "ab%2fcd", prefix + "abc?digest=wrong",
		prefix + "abc?_state=1&_state=2", prefix + "abc#broken", "/v2/elsewhere/blobs/uploads/abc",
		"http://core.test:443" + prefix + "abc", "https://user@core.test:443" + prefix + "abc",
		"https://other.test:443" + prefix + "abc", "//other.test" + prefix + "abc",
	} {
		_, _, err := c.uploadTarget(prefix, loc)
		require.Error(t, err, loc)
	}
}

func TestOCITransferValidation(t *testing.T) {
	const path = "file"
	payload := []byte("package")
	b := blobInfo{Size: int64(len(payload)), Digest: digest.FromBytes(payload).String()}
	_, manifest, err := packageEnvelope(testOCIRepo, path, b)
	require.NoError(t, err)
	for _, tc := range []struct {
		name        string
		data        []byte
		validHeader bool
	}{
		{"digest", manifest, false},
		{"config", bytes.Replace(manifest, []byte(packageConfig), []byte("application/json"), 1), true},
		{"changed path", bytes.Replace(manifest, []byte(`"file"`), []byte(`"else"`), 1), true},
		{"oversized", bytes.Repeat([]byte{'x'}, manifestLimit+1), true},
		{"invalid", []byte("{}"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := registryFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", oci.MediaTypeImageManifest)
				d := digest.FromBytes(tc.data)
				if !tc.validHeader {
					d = digest.FromBytes(nil)
				}
				w.Header().Set("Docker-Content-Digest", d.String())
				_, _ = w.Write(tc.data)
			}))
			_, err := c.lookup(t.Context(), testOCIRepo, objectTag(path), path)
			require.ErrorIs(t, err, errPackageContent)
		})
	}
	for _, corrupt := range []string{"short", "changed", "too long"} {
		c := registryFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, corrupt)
		}))
		require.ErrorIs(t, c.download(t.Context(), testOCIRepo, b, io.Discard), errPackageContent)
	}
	c := registryFixture(t, registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	for _, input := range []string{"changed", "short", "package-extra"} {
		err = c.upload(t.Context(), testOCIRepo, objectTag(path), path, b, strings.NewReader(input))
		require.Error(t, err)
	}
	_, err = c.lookup(t.Context(), testOCIRepo, objectTag(path), path)
	require.ErrorIs(t, err, errMissing)
}

func TestOCINoCredentialRedirect(t *testing.T) {
	var count atomic.Int32
	c := registryFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		w.Header().Set("Location", "https://outside.invalid/secret?_state=private")
		w.WriteHeader(http.StatusTemporaryRedirect)
		_, _ = io.WriteString(w, "private backend detail")
	}))
	b := blobInfo{Digest: digest.FromBytes(nil).String()}
	err := c.download(t.Context(), testOCIRepo, b, io.Discard)
	require.ErrorIs(t, err, errRegistry)
	require.NotContains(t, err.Error(), "private")
	_, err = c.lookup(t.Context(), "demo/../other", "tag", "file")
	require.Error(t, err)
	_, err = c.lookup(t.Context(), testOCIRepo, "../other", "file")
	require.Error(t, err)
	require.EqualValues(t, 1, count.Load())
}

// The 2.15 abstractor reads the manifest through the registry client.
type inventoryRegistry struct {
	harborregistry.Client
	raw []byte
}

func (r inventoryRegistry) PullManifest(_, _ string, _ ...string) (distribution.Manifest, string, error) {
	manifest, _, err := distribution.UnmarshalManifest(oci.MediaTypeImageManifest, r.raw)
	return manifest, digest.FromBytes(r.raw).String(), err
}

// Skip the separate processor stage that would fetch configuration from
// Harbor's live default client. Keep the actual type resolver in the test.
type inventoryProcessor struct {
	processor.Processor
	content []byte
}

func (p *inventoryProcessor) AbstractMetadata(_ context.Context, _ *artifact.Artifact, content []byte) error {
	p.content = content
	return nil
}

// Confirm the same metadata and inclusive byte count that Harbor uses when
// creating an inventory record for this media type.
func TestOCIHarborInventory(t *testing.T) {
	const path = "org/example/1.2.3.jar"
	b := blobInfo{Size: 3, Digest: digest.FromString("jar").String()}
	config, raw, err := packageEnvelope("demo/cp-packages/maven", path, b)
	require.NoError(t, err)
	handler := &inventoryProcessor{Processor: processor.Get(packageArtifact)}
	require.NoError(t, processor.Register(handler, packageArtifact))
	t.Cleanup(func() { delete(processor.Registry, packageArtifact) })
	var art artifact.Artifact
	original := harborregistry.Cli
	harborregistry.Cli = inventoryRegistry{raw: raw}
	abstractor := controller.NewAbstractor()
	harborregistry.Cli = original
	require.NoError(t, abstractor.AbstractMetadata(t.Context(), &art))
	require.Equal(t, raw, handler.content)
	require.Equal(t, "PACKAGE", processor.Get(art.ResolveArtifactType()).GetArtifactType(t.Context(), &art))
	require.Equal(t, path, art.Annotations[packagePath])
	require.Equal(t, int64(len(raw)+len(config))+b.Size, art.Size)
}
