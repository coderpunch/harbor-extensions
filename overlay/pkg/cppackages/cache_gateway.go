// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func (repo repository) cacheRoute(path string) (cacheRoute, bool) {
	if path == "" || len(path) > 3900 || !repo.validCachePath(path) {
		return cacheRoute{}, false
	}
	var route cacheRoute
	var ok bool
	switch repo.Format {
	case "npm":
		route, ok = repo.npmCache(path)
	case "pypi":
		route, ok = repo.pypiCache(path)
	case "cargo":
		route, ok = repo.cargoCache(path)
	case "nix":
		route, ok = repo.nixCache(path)
	default:
		route, ok = repo.treeCache(path)
	}
	if route.path == "" {
		route.path = path
	}
	return route, ok
}

func (repo repository) serveCache(w http.ResponseWriter, r *http.Request, path string, store nativeStore, lock lockFunc, transport http.RoundTripper) {
	if repo.Format == "cargo" && repo.serveCargoAPI(w, r, path, store, cargoNames) {
		return
	}
	route, ok := repo.cacheRoute(path)
	if !ok {
		nativeFailure(w, errMissing)
		return
	}
	if ranges := r.Header.Values("Range"); len(ranges) > 1 || len(ranges) == 1 && !byteRange.MatchString(ranges[0]) {
		http.Error(w, "single byte range required", 416)
		return
	}
	c := packageCache{repo: repo, store: store, lock: lock, transport: transport}
	if err := c.serve(w, r, route); err != nil {
		if errors.Is(err, errWriterBusy) {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "cache writer unavailable", 503)
			return
		}
		nativeFailure(w, err)
	}
}

func (c *packageCache) serve(w http.ResponseWriter, r *http.Request, route cacheRoute) error {
	ctx := r.Context()
	if route.local != nil || route.index != nil {
		if c.repo.Format == "pypi" && route.index != nil {
			return c.servePyPIIndex(w, r, route)
		}
		data, status := route.local, "local"
		if route.index != nil {
			idx, result, err := c.index(ctx, route)
			if err != nil {
				return err
			}
			data, status = idx.data, result
		}
		serveCachedContent(w, r, status, route.media, fmt.Sprintf("sha256:%x", sha256.Sum256(data)), bytes.NewReader(data))
		return nil
	}
	want := cacheFile{digest: route.digest}
	if route.parent != "" {
		parent, ok := c.repo.cacheRoute(route.parent)
		if !ok || parent.index == nil {
			return errIntegrity
		}
		idx, _, err := c.index(ctx, parent)
		if err != nil {
			return err
		}
		want, ok = idx.files[route.path]
		if !ok {
			return errMissing
		}
	}
	return c.servePayload(w, r, route, want)
}

func serveCachedContent(w http.ResponseWriter, r *http.Request, status, media, digest string, data io.ReadSeeker) {
	if media == "" {
		media = "application/octet-stream"
	}
	h := w.Header()
	h.Set("Content-Type", media)
	h.Set("ETag", strconv.Quote(digest))
	h.Set("X-Checksum-Sha256", strings.TrimPrefix(digest, "sha256:"))
	h.Set("X-Harbor-Package-Cache", status)
	http.ServeContent(w, r, "", time.Time{}, data)
}
