// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"syscall"
)

var (
	errUnavailable = errors.New("upstream unavailable")
	errDenied      = errors.New("upstream denied request")
)

// Fetch only a complete representation. No client headers, proxy settings,
// redirects, cookies, query parameters or remote authorization challenges.
func (c *packageCache) fetch(ctx context.Context, path, accept string, asset bool, dst io.Writer, limit int64, want cacheFile) (blobInfo, error) {
	if path == "" || len(path) > 4096 || !c.repo.validCachePath(path) {
		return blobInfo{}, errIntegrity
	}
	up := c.repo.Upstream
	target, auth := *up.base, up.authorization
	if c.repo.Format == "go" && strings.HasPrefix(path, "sumdb/") {
		// Only use the configured checksum server. Never forward the module
		// source credential, even when the two endpoints share an origin.
		if up.SumDB == nil || asset {
			return blobInfo{}, errIntegrity
		}
		var matched bool
		path, matched = strings.CutPrefix(path, up.SumDB.prefix)
		if !matched || path == "" {
			return blobInfo{}, errIntegrity
		}
		target, auth = *up.SumDB.base, ""
	} else if asset {
		target = *up.assets
		// An explicit asset base is always anonymous, even on the same host.
		if up.AssetsURL != "" {
			auth = ""
		}
	}
	target.Path += path
	if !asset && c.repo.Format == "npm" && strings.HasPrefix(path, "@") && npmName.MatchString(path) {
		raw := target.EscapedPath()
		i := strings.LastIndexByte(raw, '/')
		target.RawPath = raw[:i] + "%2F" + raw[i+1:]
	}
	req := (&http.Request{Method: http.MethodGet, URL: &target, Header: make(http.Header)}).WithContext(ctx)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := c.transport.RoundTrip(req)
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EHOSTUNREACH) ||
			errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, io.EOF) || errors.Is(err, context.DeadlineExceeded) {
			return blobInfo{}, errUnavailable
		}
		return blobInfo{}, errRegistry
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case 404, 410:
		return blobInfo{}, errMissing
	case 401, 403:
		return blobInfo{}, errDenied
	case 429, 500, 502, 503, 504:
		return blobInfo{}, errUnavailable
	default:
		return blobInfo{}, errRegistry
	}
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && enc != "identity" ||
		resp.Header.Get("Content-Range") != "" || resp.ContentLength > limit || len(resp.Header.Values("Content-Encoding")) > 1 {
		return blobInfo{}, errIntegrity
	}
	sum := sha256.New()
	writer := io.MultiWriter(dst, sum)
	strong := sha512.New()
	if strings.HasPrefix(want.digest, "sha512:") {
		writer = io.MultiWriter(writer, strong)
	}
	n, err := io.Copy(writer, io.LimitReader(resp.Body, limit+1))
	if err != nil || n > limit || resp.ContentLength >= 0 && resp.ContentLength != n ||
		want.size != 0 && want.size != n {
		return blobInfo{}, errIntegrity
	}
	hash := fmt.Sprintf("%x", sum.Sum(nil))
	b := blobInfo{Size: n, Digest: "sha256:" + hash}
	if got := resp.Header.Values("X-Checksum-Sha256"); len(got) > 1 || len(got) == 1 && !strings.EqualFold(got[0], hash) {
		return blobInfo{}, errIntegrity
	}
	if asset && (want.digest == "" || want.digest != b.Digest && want.digest != fmt.Sprintf("sha512:%x", strong.Sum(nil))) {
		return blobInfo{}, errIntegrity
	}
	return b, nil
}
