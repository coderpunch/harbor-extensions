// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type reviewFixture struct {
	policy              reviewPolicy
	publisher, reviewer ed25519.PrivateKey
}

func newReviewFixture(t *testing.T) reviewFixture {
	t.Helper()
	pk, publisher, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	rk, reviewer, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	encode := base64.StdEncoding.EncodeToString
	return reviewFixture{reviewPolicy{
		Directory: t.TempDir(), Policy: "release-1", PublisherKey: encode(pk), ReviewerKey: encode(rk),
		MaxAge: 3600, MaxDatabaseAge: 86400,
	}, publisher, reviewer}
}

func reviewJSON(t *testing.T, obj any) []byte {
	t.Helper()
	data, err := json.Marshal(obj)
	require.NoError(t, err)
	return data
}

func (f reviewFixture) enable(t *testing.T, repo *repository) *reviewPolicy {
	t.Helper()
	repo.Review = reviewJSON(t, f.policy)
	require.NoError(t, repo.configureReview())
	require.NotNil(t, repo.review)
	return repo.review
}

func reviewDigest(data []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(data)) }

func (f reviewFixture) decision(t *testing.T, p *reviewPolicy, key string, data []byte, verdict string) (packageSubject, packageDecision) {
	t.Helper()
	assets := p.assetsOrigin
	subject := packageSubject{ProjectID: p.projectID, Project: p.project, Format: p.format, Origin: p.origin, AssetsOrigin: &assets, Path: key, Digest: reviewDigest(data)}
	now := time.Now().Unix()
	n := int64(0)
	return subject, packageDecision{SubjectDigest: reviewDigest(reviewJSON(t, subject)), Verdict: verdict,
		ReviewedAt: now - 1, ExpiresAt: now + 600, DatabaseUpdatedAt: now - 300, Policy: p.Policy, Scanner: "trivy",
		ScannerVersion: "0.69.1", ReportDigest: reviewDigest([]byte("report")), Findings: &n}
}

func (f reviewFixture) sign(subject, decision []byte) reviewEnvelope {
	encode := base64.StdEncoding.EncodeToString
	return reviewEnvelope{Subject: encode(subject), Review: encode(decision),
		PublisherSignature: encode(ed25519.Sign(f.publisher, append([]byte(subjectDomain), subject...))),
		ReviewerSignature:  encode(ed25519.Sign(f.reviewer, append([]byte(reviewDomain), decision...)))}
}

func (f reviewFixture) publish(t *testing.T, p *reviewPolicy, subject packageSubject, decision packageDecision) string {
	t.Helper()
	record := f.sign(reviewJSON(t, subject), reviewJSON(t, decision))
	name := filepath.Join(p.Directory, p.evidenceName(subject.Path, subject.Digest))
	require.NoError(t, os.WriteFile(name+".tmp", reviewJSON(t, record), 0600))
	require.NoError(t, os.Rename(name+".tmp", name))
	return name
}

func TestReviewConfiguration(t *testing.T) {
	f := newReviewFixture(t)
	auth := file(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("robot$demo+storage:dummy")))
	parse := func(doc, storage string) (repositories, error) {
		return load(file(t, fmt.Sprintf(`{"repositories":[{"project":"demo","project_id":7,"format":"cargo","storage":"%s","url":"https://harbor.example.org/","authorization_file":%q,"review":%s}]}`, storage, auth, doc)))
	}
	valid := string(reviewJSON(t, f.policy))
	repos, err := parse(valid, "harbor")
	require.NoError(t, err)
	require.NotNil(t, repos["cargo/demo"].review)
	_, err = parse(valid, "external")
	require.Error(t, err)
	for _, raw := range []string{"null", "{}", `{"missing":true}`,
		strings.Replace(valid, f.policy.Directory, "relative", 1),
		strings.Replace(valid, f.policy.PublisherKey, f.policy.ReviewerKey, 1),
		strings.Replace(valid, f.policy.ReviewerKey, "broken", 1),
		strings.Replace(valid, "3600", "0", 1), strings.Replace(valid, "86400", "99999999", 1),
		strings.Replace(valid, "release-1", "-policy", 1),
		strings.Replace(valid, "{", `{"policy":"extra",`, 1),
		strings.Replace(valid, "{", `{"unknown":false,`, 1)} {
		_, err := parse(raw, "harbor")
		require.Error(t, err, raw)
	}
}

// Public evidence produced by integrations/package-review/review.py for a
// synthetic npm package scanned with Trivy rootfs and fs. Freeze only the
// verifier clock so the real two-party signatures and expiry stay testable.
func TestReviewCLIInterop(t *testing.T) {
	dir, err := filepath.Abs("testdata")
	require.NoError(t, err)
	repo := repository{ID: 7, Project: "demo", Format: "npm", Storage: "harbor", URL: "https://harbor.example.org/",
		Review: reviewJSON(t, reviewPolicy{
			Directory: dir, Policy: "prod-20261224", MaxAge: 86400, MaxDatabaseAge: 172800,
			PublisherKey: "TCw3FiDbSYZnJk3xyXC+28A9g1BK0CZKAVbDT9DK+h8=",
			ReviewerKey:  "RSQWwudZhejMyYX0EtbL7UbWnBiCnZ4umltl1/PPexE=",
		})}
	require.NoError(t, repo.configureReview())
	const path = "demo/-/demo-1.0.0.tgz"
	const digest = "sha256:5f41a11c4b8a1fb1ce6f215cc8029240f05d5404517ee18945de6c1db0b79aa1"
	require.True(t, repo.review.allows(path, digest, 1798156362))
	require.False(t, repo.review.allows(path, digest, 1798242762))
}

func TestReviewRequiresBothSignaturesAndExactBinding(t *testing.T) {
	f := newReviewFixture(t)
	p := f.enable(t, &repository{ID: 7, Project: "demo", Format: "npm", Storage: "harbor", URL: "https://harbor.example.org/",
		Upstream: &upstream{URL: "https://packages.example.org/", AssetsURL: "https://assets.example.org/"}})
	s, d := f.decision(t, p, "demo/-/demo-1.0.0.tgz", []byte("test"), "approve")
	encode := func(v any) []byte { return reviewJSON(t, v) }
	raw := encode(f.sign(encode(s), encode(d)))
	now := time.Now().Unix()
	accept := func(record []byte) bool { return p.approved(record, s.Path, s.Digest, now) }
	require.True(t, accept(raw))
	require.False(t, p.approved(raw, s.Path, s.Digest, d.ExpiresAt))
	require.False(t, p.approved(raw, s.Path, s.Digest, d.ReviewedAt-1))
	for _, edit := range []func(*packageSubject){
		func(x *packageSubject) { x.ProjectID++ }, func(x *packageSubject) { x.Project = "other" },
		func(x *packageSubject) { x.Format = "cargo" }, func(x *packageSubject) { x.Origin = "https://other.example.org/" },
		func(x *packageSubject) { x.AssetsOrigin = nil }, func(x *packageSubject) { v := ""; x.AssetsOrigin = &v },
		func(x *packageSubject) { x.Path += "2" }, func(x *packageSubject) { x.Digest = reviewDigest(nil) },
	} {
		changed, review := s, d
		edit(&changed)
		review.SubjectDigest = reviewDigest(encode(changed))
		require.False(t, accept(encode(f.sign(encode(changed), encode(review)))))
	}
	for _, edit := range []func(*packageDecision){
		func(x *packageDecision) { x.SubjectDigest = reviewDigest(nil) }, func(x *packageDecision) { x.Verdict = "quarantine" },
		func(x *packageDecision) { x.Verdict = "revoke" }, func(x *packageDecision) { x.Verdict = "unknown" },
		func(x *packageDecision) { x.ExpiresAt = x.ReviewedAt + 3601 }, func(x *packageDecision) { x.ExpiresAt = now },
		func(x *packageDecision) { x.DatabaseUpdatedAt = now - 86401 }, func(x *packageDecision) { x.DatabaseUpdatedAt = x.ReviewedAt + 1 },
		func(x *packageDecision) { x.Scanner = "other" }, func(x *packageDecision) { x.ScannerVersion = "" },
		func(x *packageDecision) { x.Policy = "old" }, func(x *packageDecision) { x.ReportDigest = "malformed" },
		func(x *packageDecision) { x.Findings = nil }, func(x *packageDecision) { v := int64(1); x.Findings = &v },
	} {
		changed := d
		edit(&changed)
		require.False(t, accept(encode(f.sign(encode(s), encode(changed)))))
	}
	other := newReviewFixture(t)
	record := f.sign(encode(s), encode(d))
	swapped := other.sign(encode(s), encode(d))
	bad := record
	bad.PublisherSignature = swapped.PublisherSignature
	require.False(t, accept(encode(bad)))
	bad = record
	bad.ReviewerSignature = swapped.ReviewerSignature
	require.False(t, accept(encode(bad)))
	duplicate := append([]byte(`{"verdict":"approve",`), encode(d)[1:]...)
	require.False(t, accept(encode(f.sign(encode(s), duplicate))))
	require.False(t, accept(append([]byte(`{"extra":1,`), raw[1:]...)))
	require.False(t, accept(nil))
}

type reviewRegistry struct {
	objectRegistry
	afterRead func()
}

func (r reviewRegistry) download(ctx context.Context, repo string, b blobInfo, w io.Writer) error {
	err := r.objectRegistry.download(ctx, repo, b, w)
	r.afterRead()
	return err
}

func TestReviewProjectionAndWithdrawal(t *testing.T) {
	f := newReviewFixture(t)
	p := f.enable(t, &repository{ID: 7, Project: "demo", Format: "maven", Storage: "harbor", URL: "https://harbor.example.org/"})
	const key = "org/demo/lib/1/lib-1.jar"
	data := []byte("test artifact")
	s, d := f.decision(t, p, key, data, "approve")
	file := f.publish(t, p, s, d)
	original, err := os.ReadFile(file)
	require.NoError(t, err)
	for _, bad := range [][]byte{nil, []byte("{}"), append(original, bytes.Repeat([]byte(" "), maxEvidenceSize)...)} {
		require.NoError(t, os.WriteFile(file, bad, 0600))
		require.ErrorIs(t, p.check(key, s.Digest), errPackageReview)
	}
	require.NoError(t, os.Remove(file))
	escaped := filepath.Join(t.TempDir(), "decision")
	require.NoError(t, os.WriteFile(escaped, original, 0600))
	require.NoError(t, os.Symlink(escaped, file))
	require.ErrorIs(t, p.check(key, s.Digest), errPackageReview)
	require.NoError(t, os.Remove(file))
	// A projected volume can use symlinks within its mount.
	require.NoError(t, os.WriteFile(filepath.Join(p.Directory, "decision"), original, 0600))
	require.NoError(t, os.Symlink("decision", file))
	store := cacheTestStore(t)
	store.review = p
	require.NoError(t, store.Save(t.Context(), key, data, false))
	store.registry = reviewRegistry{store.registry, func() { require.NoError(t, os.Remove(file)) }}
	rec := httptest.NewRecorder()
	store.serveFile(rec, httptest.NewRequest("GET", "/", nil), key)
	require.Equal(t, 403, rec.Code)
	require.NotContains(t, rec.Body.String(), string(data))
	f.publish(t, p, s, d)
	buf, err := store.Load(t.Context(), key, maxUpload)
	require.ErrorIs(t, err, errPackageReview)
	require.Nil(t, buf)
}

// Exercise each hosted publication path. Verify the exact payload under
// review, rather than the upload's multipart or protocol framing.
func TestReviewHostedFormats(t *testing.T) {
	for _, format := range []string{"npm", "pypi", "cargo", "maven", "go", "homebrew", "nix"} {
		t.Run(format, func(t *testing.T) {
			f := newReviewFixture(t)
			repo := repository{ID: 7, Project: "demo", Format: format, Storage: "harbor", URL: "https://harbor.example.org/"}
			p := f.enable(t, &repo)
			store := cacheTestStore(t)
			store.review = p
			lease := func(context.Context, string) (func(), error) { return func() {}, nil }
			method, contentType := "PUT", ""
			body := []byte("fixture")
			var key, endpoint string
			var wire []byte
			switch format {
			case "npm":
				key, endpoint = "demo/-/demo-1.0.0.tgz", "demo"
				wire, body = npmFixture(t, "demo", "1.0.0", "latest", "demo", "^1")
			case "cargo":
				key, endpoint = "crates/Fixture/1.2.3/download", "api/v1/crates/new"
				body = cargoTestArchive(t, "Fixture", "1.2.3", "src/lib.rs")
				wire = cargoTestPayload(`{"name":"Fixture","vers":"1.2.3","deps":[],"features":{}}`, body)
			case "pypi":
				key, endpoint, method = "packages/demo-pkg/"+pypiTestWheel, "legacy/", "POST"
				body = pypiWheel(t)
				var buf bytes.Buffer
				form := multipart.NewWriter(&buf)
				for k, v := range map[string]string{":action": "file_upload", "protocol_version": "1", "filetype": "bdist_wheel", "pyversion": "py3", "name": "Demo.Pkg", "version": "1.2.3", "sha256_digest": fmt.Sprintf("%x", sha256.Sum256(body))} {
					require.NoError(t, form.WriteField(k, v))
				}
				w, err := form.CreateFormFile("content", pypiTestWheel)
				require.NoError(t, err)
				_, err = w.Write(body)
				require.NoError(t, err)
				require.NoError(t, form.Close())
				wire, contentType = buf.Bytes(), form.FormDataContentType()
			case "go":
				key = "example.org/demo/@v/v1.0.0.zip"
			case "homebrew":
				key = "bottles/demo--1.0.0.x86_64_linux.bottle.tar.gz"
			case "maven":
				key = "org/example/demo/1/demo-1.jar"
			case "nix":
				key = "nar/abc.nar.xz"
			}
			seeded := format == "go" || format == "homebrew"
			if wire == nil {
				wire, endpoint = body, key
				if seeded {
					endpoint = "_seed/" + key
				}
			}
			call := func(verb, path string, data []byte, partial bool) *httptest.ResponseRecorder {
				t.Helper()
				req := httptest.NewRequest(verb, "/", bytes.NewReader(data))
				if contentType != "" {
					req.Header.Set("Content-Type", contentType)
				}
				if seeded {
					req.Header.Set("X-Checksum-Sha256", fmt.Sprintf("%x", sha256.Sum256(body)))
				}
				if partial {
					req.Header.Set("Range", "bytes=1-2")
				}
				rec := httptest.NewRecorder()
				repo.serveNative(rec, req, path, strings.HasPrefix(path, "_seed/"), store, lease)
				return rec
			}
			publication := func() int { return call(method, endpoint, wire, false).Code }
			require.Equal(t, 403, publication())
			s, d := f.decision(t, p, key, body, "quarantine")
			f.publish(t, p, s, d)
			require.Equal(t, 403, publication())
			_, err := store.registry.lookup(t.Context(), store.repo, objectTag(key), key)
			require.ErrorIs(t, err, errMissing)
			d.Verdict = "approve"
			f.publish(t, p, s, d)
			code := publication()
			require.Contains(t, []int{200, 201}, code)
			require.Equal(t, body, call("GET", key, nil, false).Body.Bytes())
			require.Equal(t, 200, call("HEAD", key, nil, false).Code)
			require.Equal(t, body[1:3], call("GET", key, nil, true).Body.Bytes())
			// Updating the database floor invalidates the old scan even
			// before the review's normal expiration.
			p.MinimumDatabaseTime = d.DatabaseUpdatedAt + 1
			require.Equal(t, 403, call("GET", key, nil, false).Code)
			d.DatabaseUpdatedAt = d.ReviewedAt
			d.ReportDigest = reviewDigest([]byte("fresh report"))
			f.publish(t, p, s, d)
			require.Equal(t, body, call("GET", key, nil, false).Body.Bytes())
			d.Verdict = "revoke"
			file := f.publish(t, p, s, d)
			require.Equal(t, 403, call("HEAD", key, nil, false).Code)
			require.Equal(t, 403, call("GET", key, nil, true).Code)
			require.NoError(t, os.Remove(file))
			require.Equal(t, 403, call("GET", key, nil, false).Code)
		})
	}
}

func TestReviewLinked(t *testing.T) {
	f := newReviewFixture(t)
	const key = "org/example/demo/1/demo-1.jar"
	data := []byte("PK\x03\x04example")
	linked := makeLinks(t, "maven")
	require.NoError(t, linked.store(t, "mid").Save(t.Context(), key, data, false))
	for _, name := range []string{"front", "mid"} {
		repo := linked.repos["maven/"+name]
		f.enable(t, &repo)
		linked.repos["maven/"+name] = repo
		if name == "front" {
			linked.call(t, "GET", key, 404)
		}
	}
	p := linked.repos["maven/mid"].review
	linked.call(t, "GET", key, 403)
	s, d := f.decision(t, p, key, data, "approve")
	f.publish(t, p, s, d)
	require.Equal(t, data, linked.call(t, "GET", key, 200).Body.Bytes())
	d.Verdict = "quarantine"
	f.publish(t, p, s, d)
	linked.call(t, "GET", key, 403)
	p.MaxAge++
	linked.call(t, "GET", key, 404)
}

func TestReviewCacheFormats(t *testing.T) {
	for _, format := range []string{"npm", "pypi", "cargo", "maven", "go", "homebrew", "nix"} {
		t.Run(format, func(t *testing.T) {
			f := newReviewFixture(t)
			data := []byte("fixture")
			var key, upstreamKey, index, metadata, assets string
			switch format {
			case "maven":
				key, data = "org/example/demo/1/demo-1.jar", []byte("PK\x03\x04example")
			case "go":
				key, data = "example.org/demo/@v/v1.2.3.mod", []byte("module example.org/demo\n")
			case "homebrew":
				key, data = "bottles/demo--1.0.0.x86_64_linux.bottle.tar.gz", []byte("\x1f\x8b\x08example")
			case "nix":
				hash := sha256.Sum256(data)
				index = nixAlphabet + ".narinfo"
				upstreamKey = fmt.Sprintf("nar/%x.nar", hash)
				key = fmt.Sprintf("nar/%s/%x.nar", nixAlphabet, hash)
				metadata = fmt.Sprintf(cacheNixInfo, "/nix/store", hash, "", "none", hash, len(data), hash, len(data))
			case "cargo":
				index, key = "fi/xt/fixture", "crates/fixture/1.2.3/download"
				metadata = fmt.Sprintf(cacheCargoRecord+"\n", sha256.Sum256(data))
			case "npm":
				index, key = cacheNPMName, cacheNPMTarball
				metadata = cacheNPMPackument("/"+key, sha512.Sum512(data))
			case "pypi":
				const name = "fixture-1.0.tar.gz"
				index, key, upstreamKey, assets = "simple/fixture/", "packages/fixture/"+name, "files/"+name, "/files/"
				metadata = fmt.Sprintf(`{"meta":{"api-version":"1.0"},"name":"fixture","files":[{"filename":%q,"url":"/files/%s","hashes":{"sha256":"%x"}}]}`, name, name, sha256.Sum256(data))
			}
			if upstreamKey == "" {
				upstreamKey = key
			}
			source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/" + upstreamKey:
					_, _ = w.Write(data)
				case "/" + index:
					_, _ = io.WriteString(w, metadata)
				default:
					http.NotFound(w, r)
				}
			}))
			defer source.Close()
			repo := repository{Format: format, Storage: "harbor", URL: "https://harbor.test/", Project: "demo", ID: 7, Upstream: &upstream{URL: source.URL + "/"}}
			if assets != "" {
				repo.Upstream.AssetsURL = source.URL + assets
			}
			require.NoError(t, repo.configureCache())
			p := f.enable(t, &repo)
			store := cacheTestStore(t)
			store.review = p
			fetch := func(code int) *httptest.ResponseRecorder {
				t.Helper()
				rec := httptest.NewRecorder()
				repo.serveCache(rec, httptest.NewRequest("GET", "/", nil), key, store, cacheUnlocked, source.Client().Transport)
				require.Equal(t, code, rec.Code, rec.Body.String())
				if code == 200 {
					require.Equal(t, data, rec.Body.Bytes())
				}
				return rec
			}
			fetch(403)
			cacheKey := repo.cachePrefix() + key
			_, err := store.registry.lookup(t.Context(), store.repo, objectTag(cacheKey), cacheKey)
			require.ErrorIs(t, err, errMissing)
			s, d := f.decision(t, p, key, data, "approve")
			f.publish(t, p, s, d)
			require.Equal(t, "miss", fetch(200).Header().Get("X-Harbor-Package-Cache"))
			source.Close()
			require.Equal(t, "hit", fetch(200).Header().Get("X-Harbor-Package-Cache"))
			d.Verdict = "revoke"
			f.publish(t, p, s, d)
			fetch(403)
		})
	}
}
