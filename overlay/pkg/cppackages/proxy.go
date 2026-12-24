// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"context"
	"crypto/tls"
	"io"
	"mime"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// A dedicated direct transport. RoundTrip cannot follow upstream redirects,
// negotiate cookies, or route backend credentials via an environment proxy.
var backend = &http.Transport{
	DialContext:            (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
	TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
	TLSHandshakeTimeout:    10 * time.Second,
	ResponseHeaderTimeout:  60 * time.Second,
	IdleConnTimeout:        90 * time.Second,
	MaxConnsPerHost:        32,
	MaxResponseHeaderBytes: 64 << 10,
	DisableCompression:     true,
}

var byteRange = regexp.MustCompile("^bytes=([0-9]+-[0-9]*|-[0-9]+)$")
var contentRange = regexp.MustCompile("^bytes [0-9]+-[0-9]+/([0-9]+|[*])$")

const maxUpload = 256 << 20
const maxReceipt = 1 << 20

func (repo repository) forward(w http.ResponseWriter, r *http.Request, path string, transport http.RoundTripper) {
	target := *repo.base
	target.Path += path
	// npm scoped metadata and publish endpoints use one encoded segment.
	if repo.Format == "npm" && strings.HasPrefix(path, "@") && npmName.MatchString(path) {
		raw := target.EscapedPath()
		i := strings.LastIndexByte(raw, '/')
		target.RawPath = raw[:i] + "%2F" + raw[i+1:]
	}
	write := r.Method != "GET" && r.Method != "HEAD"
	timeout := 10 * time.Minute
	if write {
		// Bound the time a client can occupy a backend connection.
		timeout = 90 * time.Second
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
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	// Construct a fresh request. No forwarded host, client credentials,
	// cookies, proxy headers, method overrides, trailers or query parameters.
	out := &http.Request{Method: r.Method, URL: &target, Header: make(http.Header)}
	out = out.WithContext(ctx)
	if repo.authorization != "" {
		out.Header.Set("Authorization", repo.authorization)
	}
	if write {
		out.ContentLength = r.ContentLength
		if r.ContentLength > 0 {
			out.Body = r.Body
		}
		out.Header.Set("Content-Type", r.Header.Get("Content-Type"))
	} else {
		if repo.Format == "pypi" && strings.HasPrefix(path, "simple/") {
			out.Header.Set("Accept", "application/vnd.pypi.simple.v1+json")
		}
		if value := r.Header.Get("Range"); byteRange.MatchString(value) {
			out.Header.Set("Range", value)
		}
	}
	resp, err := transport.RoundTrip(out)
	if err != nil {
		http.Error(w, "repository unavailable", 502)
		return
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case 200, 201, 202, 204, 206:
	case 400, 403, 404, 409, 410, 413, 415, 416, 422, 429:
		http.Error(w, http.StatusText(resp.StatusCode), resp.StatusCode)
		return
	default:
		http.Error(w, "repository unavailable", 502)
		return
	}
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
		http.Error(w, "unexpected backend encoding", 502)
		return
	}
	// Bound publish receipts before committing a successful client status.
	var body []byte
	if write {
		body, err = io.ReadAll(io.LimitReader(resp.Body, maxReceipt+1))
		if err != nil || len(body) > maxReceipt {
			http.Error(w, "invalid receipt", 502)
			return
		}
	}
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	switch ct {
	case "application/json", "application/vnd.pypi.simple.v1+json":
	default:
		ct = "application/octet-stream"
	}
	h := w.Header()
	h.Set("Content-Disposition", "attachment")
	h.Set("Content-Type", ct)
	if resp.ContentLength >= 0 && resp.StatusCode != 204 {
		h.Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	}
	if resp.StatusCode == 206 || resp.StatusCode == 200 {
		if v := resp.Header.Get("Content-Range"); contentRange.MatchString(v) {
			h.Set("Content-Range", v)
		}
		if resp.Header.Get("Accept-Ranges") == "bytes" {
			h.Set("Accept-Ranges", "bytes")
		}
	}
	w.WriteHeader(resp.StatusCode)
	if write {
		_, _ = w.Write(body)
		return
	}
	if r.Method != "HEAD" {
		if _, err = io.Copy(w, resp.Body); err != nil {
			panic(http.ErrAbortHandler)
		}
	}
}
