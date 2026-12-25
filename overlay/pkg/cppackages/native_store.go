// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

type packageStore interface {
	Load(context.Context, string, int64) ([]byte, error)
	Save(context.Context, string, []byte, bool) error
}

var (
	errMissing   = errors.New("package not found")
	errConflict  = errors.New("package content conflicts with existing object")
	errIntegrity = errors.New("invalid package digest or size")
)

type blobInfo struct {
	Size   int64
	Digest string
}

type objectRegistry interface {
	lookup(context.Context, string, string, string) (blobInfo, error)
	download(context.Context, string, blobInfo, io.Writer) error
	upload(context.Context, string, string, string, blobInfo, io.Reader) error
}

type nativeStore struct {
	registry objectRegistry
	repo     string
	review   *reviewPolicy
}

// Keep the object path in the manifest. Tags never contain user-controlled
// syntax, and immutable payloads can be protected by a Harbor p-* rule.
func objectTag(path string) string {
	class := "p"
	if strings.HasPrefix(path, ".meta/") {
		class = "m"
	}
	return fmt.Sprintf("%s-%x", class, sha256.Sum256([]byte(path)))
}

func (s nativeStore) info(ctx context.Context, path string) (blobInfo, error) {
	b, err := s.registry.lookup(ctx, s.repo, objectTag(path), path)
	if err != nil {
		return blobInfo{}, err
	}
	if b.Size < 0 || b.Size > maxUpload {
		return blobInfo{}, errIntegrity
	}
	if err := s.review.check(path, b.Digest); err != nil {
		return blobInfo{}, err
	}
	return b, nil
}

type cappedWriter struct {
	dst  io.Writer
	left int64
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > w.left {
		return 0, errIntegrity
	}
	n, err := w.dst.Write(p)
	w.left -= int64(n)
	return n, err
}

// Stage only into private storage. Callers release bytes after the digest
// matches and a decision is still valid at the end of a slow download.
func (s nativeStore) read(ctx context.Context, path string, b blobInfo, out io.Writer) error {
	sum := sha256.New()
	w := &cappedWriter{dst: io.MultiWriter(out, sum), left: b.Size}
	if err := s.registry.download(ctx, s.repo, b, w); err != nil {
		return err
	}
	if w.left != 0 || b.Digest != fmt.Sprintf("sha256:%x", sum.Sum(nil)) {
		return errIntegrity
	}
	return s.review.check(path, b.Digest)
}

func (s nativeStore) Load(ctx context.Context, path string, limit int64) ([]byte, error) {
	b, err := s.info(ctx, path)
	if err != nil {
		return nil, err
	}
	if b.Size > limit {
		return nil, errIntegrity
	}
	var buf bytes.Buffer
	if err := s.read(ctx, path, b, &buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (s nativeStore) Save(ctx context.Context, path string, data []byte, replace bool) error {
	b := blobInfo{Size: int64(len(data)), Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(data))}
	return s.put(ctx, path, b, bytes.NewReader(data), replace)
}

func (s nativeStore) put(ctx context.Context, path string, b blobInfo, payload io.Reader, replace bool) error {
	if b.Size < 0 || b.Size > maxUpload || replace != strings.HasPrefix(path, ".meta/") {
		return errIntegrity
	}
	// Deny before the first upload, even for cache misses and identical retries.
	if err := s.review.check(path, b.Digest); err != nil {
		return err
	}
	prev, err := s.info(ctx, path)
	if err == nil {
		if prev == b {
			return nil
		}
		if !replace {
			return errConflict
		}
	} else if !errors.Is(err, errMissing) {
		return err
	}
	if err := s.registry.upload(ctx, s.repo, objectTag(path), path, b, payload); err != nil {
		return err
	}
	// Check the committed tag before acknowledging the publication.
	committed, err := s.info(ctx, path)
	if err != nil {
		return err
	}
	if committed != b {
		return errIntegrity
	}
	return nil
}

// Stage on a private file so a failed hash check cannot leak partial bytes.
// Unlink immediately on Linux to avoid retaining artifacts after a crash.
func packageTemp() (*os.File, error) {
	f, err := os.CreateTemp("", "harbor-pkg-*")
	if err != nil {
		return nil, err
	}
	if err := os.Remove(f.Name()); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
