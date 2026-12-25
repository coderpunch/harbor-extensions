// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/goharbor/harbor/src/common/security"
	robotctx "github.com/goharbor/harbor/src/common/security/robot"
	"github.com/goharbor/harbor/src/controller/robot"
	"github.com/goharbor/harbor/src/lib/config"
	harborredis "github.com/goharbor/harbor/src/lib/redis"
)

func maySeed(actor security.Context, projectID int64) bool {
	if actor.IsSysAdmin() {
		return true
	}
	principal, ok := actor.(*robotctx.SecurityContext)
	return ok && principal.User() != nil && principal.User().Level == robot.LEVELPROJECT && principal.User().ProjectID == projectID
}

const transferTime = 10 * time.Minute

var (
	packageSlots  = make(chan struct{}, 4)
	errWriterBusy = errors.New("repository writer busy")
)

// Serialize read-modify-write operations across Core replicas. The request
// deadline ends before this lease. Never delete a successor's lock.
func writerLease(ctx context.Context, repo string) (func(), error) {
	client, err := harborredis.GetHarborClient()
	if err != nil {
		return nil, err
	}
	key := "cppackages:writer:" + repo
	owner := rand.Text()
	ok, err := client.SetNX(ctx, key, owner, transferTime+time.Minute).Result()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errWriterBusy
	}
	return func() {
		release, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		client.Eval(release, `if redis.call("GET",KEYS[1]) == ARGV[1] then return redis.call("DEL",KEYS[1]) end return 0`, []string{key}, owner)
	}, nil
}

func (repo repository) native(w http.ResponseWriter, r *http.Request, path string, seeding bool, transport http.RoundTripper) {
	store, err := repo.packageStore(r.Context(), transport)
	if err != nil {
		http.Error(w, "invalid registry service account", 503)
		return
	}
	repo.serveNative(w, r, path, seeding, store, writerLease)
}

func (repo repository) packageStore(ctx context.Context, transport http.RoundTripper) (nativeStore, error) {
	if !strings.HasPrefix(repo.robotName, config.RobotPrefix(ctx)+repo.Project+"+") {
		return nativeStore{}, errRegistry
	}
	client := &registryClient{base: repo.base, transport: transport, authorization: repo.authorization}
	return nativeStore{registry: client, repo: repo.Project + "/cp-packages/" + repo.Format, review: repo.review}, nil
}

type lockFunc func(context.Context, string) (func(), error)

func (repo repository) serveNative(w http.ResponseWriter, r *http.Request, path string, seeding bool, store nativeStore, lock lockFunc) {
	select {
	case packageSlots <- struct{}{}:
		defer func() { <-packageSlots }()
	default:
		http.Error(w, "package service busy", 503)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), transferTime)
	defer cancel()
	r = r.WithContext(ctx)
	writing := r.Method != "GET" && r.Method != "HEAD"
	if !writing && repo.LinkedRead {
		if routes := repo.linkedRoutes(ctx); len(routes) > 1 {
			if key, ok := linkedAnchor(repo.Format, path); ok {
				var err error
				repo, store, err = resolveLinked(ctx, routes, key, store)
				if err != nil {
					nativeFailure(w, err)
					return
				}
			}
		}
	}
	if repo.Upstream != nil {
		if writing || seeding {
			http.Error(w, "read only cache", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Disposition", "attachment")
		repo.serveCache(w, r, path, store, lock, backend)
		return
	}
	if writing {
		if r.ContentLength < 0 {
			http.Error(w, "content length required", 411)
			return
		}
		if r.ContentLength > maxUpload {
			http.Error(w, "upload too large", 413)
			return
		}
		if r.Header.Get("Content-Encoding") != "" {
			http.Error(w, "encoded upload unsupported", 415)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxUpload)
		unlock, err := lock(ctx, store.repo)
		if err != nil {
			if errors.Is(err, errWriterBusy) {
				w.Header().Set("Retry-After", "1")
				http.Error(w, "retry publication", 409)
			} else {
				http.Error(w, "write coordination unavailable", 503)
			}
			return
		}
		defer unlock()
	}
	w.Header().Set("Content-Disposition", "attachment")
	if seeding {
		path = strings.TrimPrefix(path, "_seed/")
		if path == "" || strings.HasPrefix(path, "_seed/") || strings.HasSuffix(path, "/") {
			http.Error(w, "invalid target", 400)
			return
		}
	} else {
		root := repo.root()
		switch repo.Format {
		case "npm":
			if serveNPMWithChanges(w, r, path, root, store, repo.Publish && repo.AllowDelete) {
				return
			}
		case "pypi":
			if servePyPI(w, r, path, root, store) {
				return
			}
		case "cargo":
			if repo.serveCargo(w, r, path, root, store) {
				return
			}
		}
	}
	key := treeKey(repo.Format, path)
	if writing {
		if !seeding && repo.Format != "maven" && repo.Format != "nix" {
			http.Error(w, "unsupported publication", 400)
			return
		}
		store.receive(w, r, key, seeding)
		return
	}
	store.serveFile(w, r, key)
}

// Protocol indices must advance independently of immutable version objects.
func treeKey(format, path string) string {
	switch format {
	case "maven":
		name := path[strings.LastIndexByte(path, '/')+1:]
		switch name {
		case "maven-metadata.xml", "maven-metadata.xml.sha1", "maven-metadata.xml.sha256", "maven-metadata.xml.sha512", "maven-metadata.xml.md5":
			return ".meta/" + path
		}
	case "go":
		if strings.HasSuffix(path, "/@v/list") || strings.HasSuffix(path, "/@latest") {
			return ".meta/" + path
		}
	case "homebrew":
		if strings.HasSuffix(path, ".json") {
			return ".meta/" + path
		}
	}
	return path
}

func nativeFailure(w http.ResponseWriter, err error) {
	w.Header().Del("X-Checksum-Sha256")
	w.Header().Del("ETag")
	w.Header().Del("Accept-Ranges")
	switch {
	case errors.Is(err, errPackageReview):
		http.Error(w, errPackageReview.Error(), http.StatusForbidden)
	case errors.Is(err, errMissing):
		http.Error(w, "package not found", 404)
	case errors.Is(err, errConflict):
		http.Error(w, "package already exists", 409)
	default:
		http.Error(w, "package storage unavailable", 502)
	}
}

func (s nativeStore) receive(w http.ResponseWriter, r *http.Request, key string, requireHash bool) {
	checks := r.Header.Values("X-Checksum-Sha256")
	if requireHash && len(checks) != 1 || len(checks) > 1 {
		http.Error(w, "one SHA-256 checksum required", 400)
		return
	}
	f, err := packageTemp()
	if err != nil {
		http.Error(w, "staging unavailable", 503)
		return
	}
	defer f.Close()
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, hash), r.Body)
	if err != nil || n != r.ContentLength || n > maxUpload {
		http.Error(w, "incomplete upload", 400)
		return
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	if len(checks) == 1 && !strings.EqualFold(checks[0], digest) {
		http.Error(w, "checksum mismatch", 400)
		return
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		nativeFailure(w, err)
		return
	}
	b := blobInfo{Size: n, Digest: "sha256:" + digest}
	if err := s.put(r.Context(), key, b, f, strings.HasPrefix(key, ".meta/")); err != nil {
		nativeFailure(w, err)
		return
	}
	w.Header().Set("X-Checksum-Sha256", digest)
	w.WriteHeader(201)
}

func (s nativeStore) serveFile(w http.ResponseWriter, r *http.Request, key string) {
	b, err := s.info(r.Context(), key)
	if err != nil {
		nativeFailure(w, err)
		return
	}
	if value := r.Header.Get("Range"); value != "" && !byteRange.MatchString(value) {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", b.Size))
		http.Error(w, "single byte range required", 416)
		return
	}
	// A tag can change between lookup and download. Fetch by immutable digest
	// and verify every byte before exposing even a partial response.
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	if strings.HasSuffix(key, ".json") {
		h.Set("Content-Type", "application/json")
	}
	h.Set("ETag", strconv.Quote(b.Digest))
	h.Set("X-Checksum-Sha256", strings.TrimPrefix(b.Digest, "sha256:"))
	h.Set("Accept-Ranges", "bytes")
	if r.Method == "HEAD" {
		h.Set("Content-Length", strconv.FormatInt(b.Size, 10))
		w.WriteHeader(200)
		return
	}
	f, err := packageTemp()
	if err != nil {
		http.Error(w, "staging unavailable", 503)
		return
	}
	defer f.Close()
	if err := s.read(r.Context(), key, b, f); err != nil {
		nativeFailure(w, err)
		return
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		nativeFailure(w, err)
		return
	}
	http.ServeContent(w, r, "", time.Time{}, f)
}
