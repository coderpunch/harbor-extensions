// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	cacheIndexLimit   = 8 << 20
	cacheOfflineLimit = 24 * time.Hour
)

type packageCache struct {
	repo      repository
	store     nativeStore
	lock      lockFunc
	transport http.RoundTripper
}

// Keep cached objects separate from publications, previous upstream routes
// and credentials with a different scope. Do not expose a bare hash of an
// upstream password in a public OCI annotation.
func (repo repository) cachePrefix() string {
	key := repo.routeKey()
	if repo.Upstream.authorization != "" {
		mac := hmac.New(sha256.New, []byte(repo.authorization))
		mac.Write([]byte(key + "\x00" + repo.Upstream.authorization))
		key = fmt.Sprintf("%x", mac.Sum(nil))
	}
	return ".cache/" + key + "/"
}

// Keep an existing module cache warm when enabling the checksum database.
// Only its metadata must be isolated by origin and verifier.
func (repo repository) indexCacheKey(path string) string {
	prefix := repo.cachePrefix()
	if db := repo.Upstream.SumDB; db != nil && strings.HasPrefix(path, db.prefix) {
		prefix += fmt.Sprintf(".sumdb/%x/", sha256.Sum256([]byte(db.URL+"\x00"+db.Verifier)))
	}
	return prefix + path
}

// A separate Redis lease per cache object lets unrelated downloads proceed.
// Wait briefly for another replica on a shared miss and always recheck
// storage after acquiring its lease.
func (c *packageCache) acquire(ctx context.Context, key string) (func(), error) {
	lease := fmt.Sprintf("%s:%x", c.store.repo, sha256.Sum256([]byte(key)))
	for i := 0; ; i++ {
		unlock, err := c.lock(ctx, lease)
		if err == nil {
			return unlock, nil
		}
		if !errors.Is(err, errWriterBusy) || i == 10 {
			return nil, errWriterBusy
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(1<<min(i, 5)) * 20 * time.Millisecond):
		}
	}
}

// Bind a small freshness record to the exact source digest. Rechecking an
// unchanged index should not duplicate megabytes of metadata on every poll.
// On an interrupted write, a missing or mismatched pair forces a refresh.
type cacheStamp struct {
	Checked int64  `json:"checked"`
	Digest  string `json:"digest"`
}

func (c *packageCache) previous(ctx context.Context, key string) ([]byte, time.Duration, error) {
	mark, err := c.store.Load(ctx, ".meta/.checked/"+key, 256)
	if errors.Is(err, errMissing) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	var s cacheStamp
	if json.Unmarshal(mark, &s) != nil {
		return nil, 0, errIntegrity
	}
	if s == (cacheStamp{}) {
		return nil, 0, nil
	}
	if s.Checked <= 0 || s.Checked > time.Now().Add(time.Minute).Unix() || !ociDigest.MatchString(s.Digest) {
		return nil, 0, errIntegrity
	}
	b, err := c.store.info(ctx, ".meta/"+key)
	if errors.Is(err, errMissing) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	if b.Digest != s.Digest {
		return nil, 0, nil
	}
	if b.Size > cacheIndexLimit {
		return nil, 0, errIntegrity
	}
	data := bytes.NewBuffer(make([]byte, 0, int(b.Size)))
	if err := c.store.read(ctx, ".meta/"+key, b, data); err != nil {
		return nil, 0, err
	}
	return data.Bytes(), time.Since(time.Unix(s.Checked, 0)), nil
}

// Revalidate the source and rebuild links on hits as well as initial reads.
// A withdrawn or access-denied index invalidates any stale fallback.
func (c *packageCache) index(ctx context.Context, route cacheRoute) (cacheIndex, string, error) {
	key := c.repo.indexCacheKey(route.path)
	ttl := time.Duration(c.repo.refreshSeconds(ctx)) * time.Second
	for pass := 0; ; pass++ {
		previous, age, err := c.previous(ctx, key)
		if err != nil {
			return cacheIndex{}, "", err
		}
		if previous != nil && age < ttl {
			idx, err := route.index(previous)
			return idx, "hit", err
		}
		// A linked read must not refresh a remote repository, even if its
		// freshness deadline passes between route selection and this read.
		if c.repo.linkedRoot != "" {
			return cacheIndex{}, "", errMissing
		}
		if pass == 0 {
			unlock, err := c.acquire(ctx, ".meta/"+key)
			if err != nil {
				return cacheIndex{}, "", err
			}
			defer unlock()
			continue
		}
		var buf bytes.Buffer
		b, err := c.fetch(ctx, route.path, route.accept, false, &buf, cacheIndexLimit, cacheFile{})
		if err != nil {
			if previous != nil {
				switch {
				case errors.Is(err, errUnavailable) && age <= cacheOfflineLimit:
					idx, err := route.index(previous)
					return idx, "stale", err
				case errors.Is(err, errMissing), errors.Is(err, errDenied):
					if e := c.store.Save(ctx, ".meta/.checked/"+key, []byte("{}"), true); e != nil {
						return cacheIndex{}, "", e
					}
				}
			}
			return cacheIndex{}, "", err
		}
		idx, err := route.index(buf.Bytes())
		if err != nil {
			return cacheIndex{}, "", err
		}
		if err := c.store.put(ctx, ".meta/"+key, b, &buf, true); err != nil {
			return cacheIndex{}, "", err
		}
		mark, err := json.Marshal(cacheStamp{Checked: time.Now().Unix(), Digest: b.Digest})
		if err != nil {
			return cacheIndex{}, "", err
		}
		return idx, "miss", c.store.Save(ctx, ".meta/.checked/"+key, mark, true)
	}
}

func (c *packageCache) payload(ctx context.Context, route cacheRoute, want cacheFile) (blobInfo, string, error) {
	key := c.repo.cachePrefix() + route.path
	for pass := 0; pass < 2; pass++ {
		b, err := c.store.info(ctx, key)
		if err == nil {
			if want.size != 0 && want.size != b.Size || strings.HasPrefix(want.digest, "sha256:") && b.Digest != want.digest {
				return blobInfo{}, "", errIntegrity
			}
			return b, "hit", nil
		}
		if !errors.Is(err, errMissing) {
			return blobInfo{}, "", err
		}
		if c.repo.linkedRoot != "" {
			return blobInfo{}, "", errMissing
		}
		if pass == 0 {
			unlock, err := c.acquire(ctx, key)
			if err != nil {
				return blobInfo{}, "", err
			}
			defer unlock()
		}
	}
	f, err := packageTemp()
	if err != nil {
		return blobInfo{}, "", err
	}
	defer f.Close()
	path := route.path
	asset := route.parent != ""
	if asset {
		path = want.path
	}
	b, err := c.fetch(ctx, path, route.accept, asset, f, maxUpload, want)
	if err != nil {
		return blobInfo{}, "", err
	}
	if route.digest != "" && b.Digest != route.digest {
		return blobInfo{}, "", errIntegrity
	}
	if route.validate != nil {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return blobInfo{}, "", err
		}
		if err := route.validate(f, b.Size); err != nil {
			return blobInfo{}, "", err
		}
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return blobInfo{}, "", err
	}
	return b, "miss", c.store.put(ctx, key, b, f, false)
}

func (c *packageCache) servePayload(w http.ResponseWriter, r *http.Request, route cacheRoute, want cacheFile) error {
	b, status, err := c.payload(r.Context(), route, want)
	if err != nil {
		return err
	}
	f, err := packageTemp()
	if err != nil {
		return err
	}
	defer f.Close()
	// Read by immutable digest after the lease has been released. Check
	// SHA-512 SRI again on hits in addition to the OCI SHA-256 digest.
	var out io.Writer = f
	strong := sha512.New()
	sri := strings.HasPrefix(want.digest, "sha512:")
	if sri {
		out = io.MultiWriter(f, strong)
	}
	if err := c.store.read(r.Context(), c.repo.cachePrefix()+route.path, b, out); err != nil {
		return err
	}
	if sri && want.digest != fmt.Sprintf("sha512:%x", strong.Sum(nil)) {
		return errIntegrity
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	serveCachedContent(w, r, status, route.media, b.Digest, f)
	return nil
}
