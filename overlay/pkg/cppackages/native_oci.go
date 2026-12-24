// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/specs-go"
	oci "github.com/opencontainers/image-spec/specs-go/v1"
)

// Use Core's authenticated distribution routes for every read and write,
// including blob uploads. Never contact a backing store directly.
type registryClient struct {
	base          *url.URL
	authorization string
	transport     http.RoundTripper
}

const (
	packageArtifact = "application/vnd.coderpunch.package.v1"
	packageConfig   = "application/vnd.coderpunch.package.config.v1+json"
	packageData     = "application/vnd.coderpunch.package.content.v1"
	packagePath     = "org.coderpunch.package.path"
	manifestLimit   = 64 << 10
)

var (
	errRegistry       = errors.New("package registry request failed")
	errPackageContent = errors.New("package content verification failed")
	ociDigest         = regexp.MustCompile("^sha256:[a-f0-9]{64}$")
	ociName           = regexp.MustCompile("^[a-z0-9][a-z0-9_.-]*(/[a-z0-9][a-z0-9_.-]*)+$")
	ociTag            = regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$")
	ociSession        = regexp.MustCompile("^[a-zA-Z0-9_-]{1,128}$")
)

func (c *registryClient) request(ctx context.Context, method, path string, query url.Values, media string, size int64, body io.Reader) (*http.Response, error) {
	if c.base == nil || c.base.Scheme != "https" || c.base.Hostname() == "" || c.base.User != nil ||
		c.base.Opaque != "" || c.base.RawQuery != "" || c.base.Fragment != "" || c.base.Path != "" && c.base.Path != "/" ||
		!strings.HasPrefix(strings.ToLower(c.authorization), "basic ") || !authorization.MatchString(c.authorization) || c.transport == nil {
		return nil, errRegistry
	}
	target := &url.URL{Scheme: "https", Host: c.base.Host, Path: path, RawQuery: query.Encode()}
	req := (&http.Request{Method: method, URL: target, Header: make(http.Header), ContentLength: size}).WithContext(ctx)
	req.Header.Set("Authorization", c.authorization)
	if media != "" {
		req.Header.Set("Content-Type", media)
	}
	if method == "GET" {
		req.Header.Set("Accept", oci.MediaTypeImageManifest+", application/octet-stream")
	}
	if size > 0 {
		req.Body = io.NopCloser(body)
	}
	// RoundTrip sends exactly one request. Do not follow redirects or expose
	// upstream URLs, upload tokens or response bodies in client errors.
	resp, err := c.transport.RoundTrip(req)
	if err != nil {
		return nil, errRegistry
	}
	if coding := resp.Header.Get("Content-Encoding"); coding != "" && coding != "identity" {
		resp.Body.Close()
		return nil, errRegistry
	}
	return resp, nil
}

func validOCIObject(b blobInfo) bool {
	return b.Size >= 0 && b.Size <= maxUpload && ociDigest.MatchString(b.Digest)
}

// The config binds an object to its repository and original package path,
// so repointing a tag to another package's manifest fails validation.
func packageEnvelope(repo, path string, b blobInfo) ([]byte, []byte, error) {
	if !validOCIObject(b) || len(path) == 0 || len(path) > 4096 {
		return nil, nil, errPackageContent
	}
	config, err := json.Marshal(struct {
		Repository string `json:"repository"`
		Path       string `json:"path"`
	}{repo, path})
	if err != nil {
		return nil, nil, errPackageContent
	}
	manifest, err := json.Marshal(oci.Manifest{
		Versioned:    specs.Versioned{SchemaVersion: 2},
		MediaType:    oci.MediaTypeImageManifest,
		ArtifactType: packageArtifact,
		Config:       oci.Descriptor{MediaType: packageConfig, Size: int64(len(config)), Digest: digest.FromBytes(config)},
		Layers:       []oci.Descriptor{{MediaType: packageData, Size: b.Size, Digest: digest.Digest(b.Digest)}},
		Annotations:  map[string]string{packagePath: path},
	})
	return config, manifest, err
}

func (c *registryClient) lookup(ctx context.Context, repo, tag, path string) (blobInfo, error) {
	if len(repo) > 255 || !ociName.MatchString(repo) || !ociTag.MatchString(tag) {
		return blobInfo{}, errRegistry
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := c.request(ctx, "GET", "/v2/"+repo+"/manifests/"+tag, nil, "", 0, nil)
	if err != nil {
		return blobInfo{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return blobInfo{}, errMissing
	}
	if resp.StatusCode != 200 {
		return blobInfo{}, errRegistry
	}
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || media != oci.MediaTypeImageManifest || resp.ContentLength > manifestLimit {
		return blobInfo{}, errPackageContent
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, manifestLimit+1))
	if err != nil || len(data) > manifestLimit || resp.Header.Get("Docker-Content-Digest") != digest.FromBytes(data).String() {
		return blobInfo{}, errPackageContent
	}
	var m oci.Manifest
	if json.Unmarshal(data, &m) != nil || len(m.Layers) != 1 {
		return blobInfo{}, errPackageContent
	}
	b := blobInfo{Size: m.Layers[0].Size, Digest: m.Layers[0].Digest.String()}
	// Compare the canonical v1 envelope including the expected config digest,
	// path, layer count and media types. Reject arbitrary OCI objects, URLs,
	// duplicate fields, embedded data and foreign layers.
	_, want, err := packageEnvelope(repo, path, b)
	if err != nil || !bytes.Equal(data, want) {
		return blobInfo{}, errPackageContent
	}
	return b, nil
}

func (c *registryClient) download(ctx context.Context, repo string, b blobInfo, out io.Writer) error {
	if len(repo) > 255 || !ociName.MatchString(repo) || !validOCIObject(b) {
		return errPackageContent
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	resp, err := c.request(ctx, "GET", "/v2/"+repo+"/blobs/"+b.Digest, nil, "", 0, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return errRegistry
	}
	if resp.ContentLength >= 0 && resp.ContentLength != b.Size {
		return errPackageContent
	}
	if got := resp.Header.Get("Docker-Content-Digest"); got != "" && got != b.Digest {
		return errPackageContent
	}
	// The caller stages these bytes before serving any part of the file.
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, sum), io.LimitReader(resp.Body, b.Size+1))
	if err != nil || n != b.Size || "sha256:"+hex.EncodeToString(sum.Sum(nil)) != b.Digest {
		return errPackageContent
	}
	return nil
}

// Only an opaque upload session on the configured Core origin and in this
// exact repository is valid. Rebuild the URL rather than reusing Location.
func (c *registryClient) uploadTarget(prefix, loc string) (string, url.Values, error) {
	u, err := url.Parse(loc)
	if err != nil || len(loc) > 8192 || u.User != nil || u.Opaque != "" || u.Fragment != "" || u.RawPath != "" ||
		(u.Scheme != "" || u.Host != "") && (u.Scheme != "https" || u.Host != c.base.Host) ||
		!strings.HasPrefix(u.Path, prefix) || !ociSession.MatchString(strings.TrimPrefix(u.Path, prefix)) {
		return "", nil, errRegistry
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(query) > 0 && (len(query) != 1 || len(query["_state"]) != 1 || query.Get("_state") == "") {
		return "", nil, errRegistry
	}
	return u.Path, query, nil
}

func (c *registryClient) putBlob(ctx context.Context, repo string, b blobInfo, body io.Reader) error {
	prefix := "/v2/" + repo + "/blobs/uploads/"
	start, err := c.request(ctx, "POST", prefix, nil, "", 0, nil)
	if err != nil {
		return err
	}
	start.Body.Close()
	if start.StatusCode != 202 {
		return errRegistry
	}
	path, query, err := c.uploadTarget(prefix, start.Header.Get("Location"))
	if err != nil {
		return err
	}
	query.Set("digest", b.Digest)
	// Check the staged bytes as the transport consumes them. A server that
	// reports success before consuming the body cannot cause a manifest PUT.
	checked := newVerifiedBody(body, b)
	if b.Size == 0 && !checked.valid.Load() {
		return errPackageContent
	}
	resp, err := c.request(ctx, "PUT", path, query, "application/octet-stream", b.Size, checked)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 201 || resp.Header.Get("Docker-Content-Digest") != b.Digest || !checked.valid.Load() {
		return errPackageContent
	}
	return nil
}

type verifiedBody struct {
	reader *io.LimitedReader
	verify func() bool
	valid  atomic.Bool
}

func newVerifiedBody(src io.Reader, b blobInfo) *verifiedBody {
	sum := sha256.New()
	v := &verifiedBody{
		reader: &io.LimitedReader{R: io.TeeReader(src, sum), N: b.Size},
		verify: func() bool {
			// The input is a staged file or in-memory buffer. Require EOF at the
			// declared length, even if a longer source has a matching prefix.
			var extra [1]byte
			_, err := io.ReadFull(src, extra[:])
			return err == io.EOF && "sha256:"+hex.EncodeToString(sum.Sum(nil)) == b.Digest
		},
	}
	if b.Size == 0 {
		v.valid.Store(v.verify())
	}
	return v
}

func (v *verifiedBody) Read(p []byte) (int, error) {
	if v.valid.Load() {
		return 0, io.EOF
	}
	n, err := v.reader.Read(p)
	if v.reader.N == 0 {
		if !v.verify() {
			return 0, errPackageContent
		}
		v.valid.Store(true)
	}
	return n, err
}

func (c *registryClient) upload(ctx context.Context, repo, tag, path string, b blobInfo, payload io.Reader) error {
	if len(repo) > 255 || !ociName.MatchString(repo) || !ociTag.MatchString(tag) || payload == nil {
		return errRegistry
	}
	config, manifest, err := packageEnvelope(repo, path, b)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	configInfo := blobInfo{Size: int64(len(config)), Digest: digest.FromBytes(config).String()}
	if err = c.putBlob(ctx, repo, configInfo, bytes.NewReader(config)); err != nil {
		return err
	}
	if err = c.putBlob(ctx, repo, b, payload); err != nil {
		return err
	}
	resp, err := c.request(ctx, "PUT", "/v2/"+repo+"/manifests/"+tag, nil, oci.MediaTypeImageManifest, int64(len(manifest)), bytes.NewReader(manifest))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 201 || resp.Header.Get("Docker-Content-Digest") != digest.FromBytes(manifest).String() {
		return errRegistry
	}
	return nil
}
