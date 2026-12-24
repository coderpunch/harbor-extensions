// SPDX-License-Identifier: Apache-2.0

package cpsftp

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
	"path"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	strict "sigs.k8s.io/json"
)

// Registry clients may otherwise fall back to HTTP for internal hosts. Pin
// every request, including token challenges and redirects, to the TLS origin.
type origin struct {
	host      string
	transport *http.Transport
}

func (o origin) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != o.host || r.URL.User != nil || (r.URL.Scheme != "https" && r.URL.Scheme != "http") {
		return nil, errors.New("registry origin mismatch")
	}
	req := r.Clone(r.Context())
	req.URL.Scheme = "https"
	return o.transport.RoundTrip(req)
}

func (c config) registry(ctx context.Context) ([]remote.Option, func(), error) {
	data, err := mounted(c.RobotFile)
	if err != nil {
		return nil, nil, err
	}
	var robot struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if problems, err := strict.UnmarshalStrict(data, &robot); err != nil || len(problems) != 0 || robot.Username == "" || robot.Password == "" {
		return nil, nil, errors.New("invalid robot credentials")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.RegistryCAFile != "" {
		pem, err := mounted(c.RegistryCAFile)
		tlsConfig.RootCAs = x509.NewCertPool()
		if err != nil || !tlsConfig.RootCAs.AppendCertsFromPEM(pem) {
			return nil, nil, errors.New("invalid registry trust anchor")
		}
	}
	tr := &http.Transport{TLSClientConfig: tlsConfig, TLSHandshakeTimeout: 15 * time.Second,
		ResponseHeaderTimeout: time.Minute, IdleConnTimeout: 30 * time.Second}
	return []remote.Option{remote.WithTransport(origin{c.ref.RegistryStr(), tr}),
		remote.WithAuth(&authn.Basic{Username: robot.Username, Password: robot.Password}),
		remote.WithContext(ctx), remote.WithJobs(3)}, tr.CloseIdleConnections, nil
}

func (c config) connect(ctx context.Context) (*sftp.Client, func(), error) {
	data, err := mounted(c.KeyFile)
	if err != nil {
		return nil, nil, err
	}
	key, err := ssh.ParsePrivateKey(data)
	if err != nil {
		return nil, nil, err
	}
	cfg := &ssh.ClientConfig{User: c.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(key)},
		HostKeyCallback: func(_ string, _ net.Addr, pub ssh.PublicKey) error {
			if ssh.FingerprintSHA256(pub) != c.HostKey {
				return errors.New("unexpected SSH host key")
			}
			return nil
		}}
	dial := net.Dialer{Timeout: 15 * time.Second}
	raw, err := dial.DialContext(ctx, "tcp", c.Address)
	if err != nil {
		return nil, nil, err
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	closeConn := func() { stop(); raw.Close() }
	_ = raw.SetDeadline(time.Now().Add(30 * time.Second))
	conn, chans, reqs, err := ssh.NewClientConn(raw, c.Address, cfg)
	if err != nil {
		closeConn()
		return nil, nil, err
	}
	client := ssh.NewClient(conn, chans, reqs)
	fs, err := sftp.NewClient(client)
	if err != nil {
		closeConn()
		return nil, nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	real, err := fs.RealPath(c.Directory)
	if err != nil || real != c.Directory {
		closeConn()
		return nil, nil, errors.New("unexpected directory")
	}
	st, err := fs.Lstat(real)
	if err != nil || !st.IsDir() {
		closeConn()
		return nil, nil, errors.New("invalid directory")
	}
	return fs, func() { closeConn(); fs.Close(); client.Close() }, nil
}

// Run performs a single transfer. Do not surface remote error bodies, URLs,
// private key data or credentials in Harbor's persisted task logs.
func Run(ctx context.Context, raw json.RawMessage) error {
	c, err := parse(raw)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Hour)
	defer cancel()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	err = c.run(ctx)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func (c config) run(ctx context.Context) error {
	opts, release, err := c.registry(ctx)
	if err != nil {
		return errors.New("cannot load Harbor robot or registry CA")
	}
	defer release()
	fs, closeConn, err := c.connect(ctx)
	if err != nil {
		return errors.New("cannot establish pinned SFTP session or open archive directory")
	}
	defer closeConn()
	var source *remote.Descriptor
	if c.Direction == "export" {
		source, err = remote.Get(c.ref, opts...)
		if err != nil {
			return errors.New("cannot resolve Harbor source tag")
		}
		if c.Digest != "" && source.Digest.String() != c.Digest {
			return errors.New("source tag digest changed")
		}
		c.Digest = source.Digest.String()
	}
	digest, err := v1.NewHash(c.Digest)
	if err != nil {
		return errors.New("unsupported artifact digest")
	}
	archive := path.Join(c.Directory, digest.Hex+".oci.tar")
	info, err := fs.Lstat(archive)
	if os.IsNotExist(err) && c.Direction == "export" {
		if err := c.export(ctx, fs, archive, source, opts); err != nil {
			return errors.New("failed to export and verify OCI archive")
		}
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > c.MaxBytes {
		return errors.New("archive missing, unsafe or too large")
	}
	dir, err := os.MkdirTemp("", "harbor-sftp-")
	if err != nil {
		return errors.New("cannot allocate OCI staging directory")
	}
	defer os.RemoveAll(dir)
	f, err := fs.Open(archive)
	if err != nil {
		return errors.New("cannot open SFTP archive")
	}
	root, err := unpack(ctx, f, dir, digest, c.MaxBytes)
	f.Close()
	if err != nil {
		return errors.New("archive verification failed")
	}
	// Reuse an existing archive only after verifying its complete graph.
	if c.Direction == "export" {
		return nil
	}
	if err := c.restore(dir, root, opts); err != nil {
		return errors.New("Harbor restore or digest verification failed")
	}
	return nil
}

func (c config) restore(dir string, root v1.Descriptor, opts []remote.Option) error {
	idx, err := layout.Path(dir).ImageIndex()
	if err != nil {
		return err
	}
	// Write and WriteIndex push dependencies before committing the target tag.
	if root.MediaType.IsIndex() {
		index, err := idx.ImageIndex(root.Digest)
		if err != nil {
			return err
		}
		if err = remote.WriteIndex(c.ref, index, opts...); err != nil {
			return err
		}
	} else {
		image, err := idx.Image(root.Digest)
		if err != nil {
			return err
		}
		if err = remote.Write(c.ref, image, opts...); err != nil {
			return err
		}
	}
	actual, err := remote.Get(c.ref, opts...)
	if err != nil || actual.Digest != root.Digest {
		return errors.New("restored digest mismatch")
	}
	return nil
}

type cancelReader struct {
	ctx context.Context
	r   io.Reader
}

func (r cancelReader) Read(buf []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(buf)
}
