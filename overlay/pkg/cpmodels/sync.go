// SPDX-License-Identifier: Apache-2.0

package cpmodels

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
)

// Run consumes an operator profile selected by the Jobservice wrapper.
func Run(ctx context.Context, config json.RawMessage) error {
	return run(ctx, config, nil)
}

func newTransport() *http.Transport {
	return &http.Transport{
		Proxy:             http.ProxyFromEnvironment,
		DialContext:       (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: true, IdleConnTimeout: 60 * time.Second,
		TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: 90 * time.Second,
	}
}

// Apply the origin check below the registry authentication transport. This
// covers Bearer token realms, upload locations and redirects alike.
type registryTransport struct {
	host string
	base http.RoundTripper
}

func (r registryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || req.URL.Host != r.host || req.URL.User != nil {
		return nil, errors.New("registry requires same-origin HTTPS")
	}
	res, err := r.base.RoundTrip(req)
	if err == nil {
		res.Body = struct {
			io.Reader
			io.Closer
		}{io.LimitReader(res.Body, 1<<20), res.Body}
	}
	return res, err
}

func exists(tag name.Tag, digest v1.Hash, opts []remote.Option) (bool, error) {
	desc, err := remote.Head(tag, opts...)
	if err != nil {
		var e *transport.Error
		if errors.As(err, &e) && e.StatusCode == http.StatusNotFound && e.Request != nil && e.Request.Method == http.MethodHead &&
			e.Request.URL.Path == "/v2/"+tag.RepositoryStr()+"/manifests/"+tag.Identifier() {
			return false, nil
		}
		return false, errors.New("Harbor manifest lookup failed")
	}
	if desc.Digest != digest {
		return false, errors.New("Harbor commit tag already has different content")
	}
	return true, nil
}

func run(ctx context.Context, config json.RawMessage, rt http.RoundTripper) error {
	p, tag, err := parse(config)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Hour)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	robotJSON, err := readFile(p.RobotFile, 64<<10)
	if err != nil {
		return err
	}
	var robot struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decode(robotJSON, &robot) || robot.Username == "" || robot.Password == "" || strings.ContainsAny(robot.Username, ":\r\n") {
		return errors.New("invalid Harbor robot credential")
	}
	var token string
	if p.HubTokenFile != "" {
		raw, err := readFile(p.HubTokenFile, 16<<10)
		if err != nil {
			return err
		}
		token = strings.TrimSpace(string(raw))
		if token == "" || strings.ContainsAny(token, " \t\r\n") {
			return errors.New("invalid Hub credential")
		}
	}
	hubRT, registryRT := rt, rt
	if rt == nil {
		h, r := newTransport(), newTransport()
		defer h.CloseIdleConnections()
		defer r.CloseIdleConnections()
		if p.RegistryCAFile != "" {
			pem, err := readFile(p.RegistryCAFile, 1<<20)
			if err != nil {
				return err
			}
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(pem) {
				return errors.New("invalid registry CA bundle")
			}
			r.TLSClientConfig.RootCAs = roots
		}
		hubRT, registryRT = h, r
	}
	s := importer{profile: p, token: token, client: &http.Client{Transport: hubRT, CheckRedirect: hubRedirect}}
	files, licenses, err := s.plan(ctx)
	if err != nil {
		return err
	}
	// Re-evaluate on every run, including repeated periodic executions.
	// No file download or registry request is allowed before this check.
	if !p.matchesApproval(files, licenses) {
		return errors.New("resolved model selection differs from the approved manifest")
	}
	s.root, err = os.MkdirTemp("", "harbor-model-")
	if err != nil {
		return errors.New("cannot allocate model staging directory")
	}
	defer os.RemoveAll(s.root)
	img, err := s.prepare(ctx, files, licenses)
	if err != nil {
		return errors.New("failed to stage verified model metadata and Git files")
	}
	digest, err := img.Digest()
	if err != nil {
		return errors.New("cannot compute ModelPack digest")
	}
	opts := []remote.Option{
		remote.WithContext(ctx), remote.WithJobs(2),
		remote.WithTransport(registryTransport{tag.RegistryStr(), registryRT}),
		remote.WithAuth(&authn.Basic{Username: robot.Username, Password: robot.Password}),
	}
	if found, err := exists(tag, digest, opts); err != nil || found {
		return err
	}
	for _, f := range files {
		if f.LFS != nil {
			if _, err := s.download(ctx, f); err != nil {
				return err
			}
		}
	}
	if found, err := exists(tag, digest, opts); err != nil || found {
		return err
	}
	if err := remote.Write(tag, img, opts...); err != nil {
		return errors.New("Harbor model upload failed")
	}
	if found, err := exists(tag, digest, opts); err != nil || !found {
		return errors.New("Harbor model digest verification failed")
	}
	return nil
}
