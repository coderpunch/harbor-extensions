// SPDX-License-Identifier: Apache-2.0

package cpsftp

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/pkg/sftp"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func writeTestFile(t *testing.T, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "data")
	require.NoError(t, os.WriteFile(p, b, 0600))
	return p
}

func testKey(t *testing.T) (ssh.Signer, []byte) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := ssh.NewSignerFromKey(key)
	require.NoError(t, err)
	block, err := ssh.MarshalPrivateKey(key, "test")
	require.NoError(t, err)
	return signer, pem.EncodeToMemory(block)
}

func serveSFTP(raw net.Conn, cfg *ssh.ServerConfig) {
	defer raw.Close()
	conn, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(reqs)
	for channel := range chans {
		if channel.ChannelType() != "session" {
			channel.Reject(ssh.UnknownChannelType, "session required")
			continue
		}
		ch, requests, err := channel.Accept()
		if err != nil {
			return
		}
		defer ch.Close()
		for req := range requests {
			var subsystem struct{ Name string }
			if req.Type != "subsystem" || ssh.Unmarshal(req.Payload, &subsystem) != nil || subsystem.Name != "sftp" {
				req.Reply(false, nil)
				continue
			}
			req.Reply(true, nil)
			svc, err := sftp.NewServer(ch)
			if err != nil {
				return
			}
			defer svc.Close()
			_ = svc.Serve()
			return
		}
	}
}

func setup(t *testing.T) config {
	t.Helper()
	host, _ := testKey(t)
	user, private := testKey(t)
	cfg := ssh.ServerConfig{PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if conn.User() != "export" || !bytes.Equal(user.PublicKey().Marshal(), key.Marshal()) {
			return nil, errors.New("denied")
		}
		return nil, nil
	}}
	cfg.AddHostKey(host)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			raw, err := l.Accept()
			if err != nil {
				return
			}
			go serveSFTP(raw, &cfg)
		}
	}()
	reg := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "robot$test" || p != "test-only-password" {
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		reg.ServeHTTP(w, r)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	c := config{
		Direction: "export", Repository: server.Listener.Addr().String() + "/team/artifact", Tag: "one",
		Address: l.Addr().String(), User: "export", HostKey: ssh.FingerprintSHA256(host.PublicKey()),
		Directory: t.TempDir(), RegistryCAFile: writeTestFile(t, ca), KeyFile: writeTestFile(t, private),
		RobotFile: writeTestFile(t, []byte(`{"username":"robot$test","password":"test-only-password"}`)),
	}
	valid, err := parse(asJSON(t, c))
	require.NoError(t, err)
	return valid
}

func asJSON(t *testing.T, c config) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(c)
	require.NoError(t, err)
	return data
}

func TestProfile(t *testing.T) {
	c := config{
		Repository: "harbor.example.org/team/ci", Tag: "one", Direction: "export", Directory: "/backups/ci",
		User: "backup", Address: "sftp.example.org:2222", HostKey: "SHA256:" + strings.Repeat("A", 43),
		RobotFile: "/missing/robot", KeyFile: "/missing/key",
	}
	require.NoError(t, Validate(asJSON(t, c)))
	for _, change := range []func(*config){
		func(x *config) { x.Direction = "import" },
		func(x *config) { x.Digest = "../../etc" },
		func(x *config) { x.User = "user@newhost" },
		func(x *config) { x.Directory = "/a/../b" },
		func(x *config) { x.KeyFile = "relative" },
		func(x *config) { x.HostKey = "" },
		func(x *config) { x.Repository = "a.example.org/p/../r" },
		func(x *config) { x.Repository = "https://harbor.example.org/x/y" },
		func(x *config) { x.Tag = "../tag" },
		func(x *config) { x.MaxBytes = -1 },
	} {
		bad := c
		change(&bad)
		require.Error(t, Validate(asJSON(t, bad)))
	}
	raw := bytes.Replace(asJSON(t, c), []byte("{"), []byte(`{"password":"inline",`), 1)
	require.Error(t, Validate(raw))
}

func TestRoundTrip(t *testing.T) {
	for _, mode := range []string{"image", "index"} {
		t.Run(mode, func(t *testing.T) {
			c := setup(t)
			opts, closeRegistry, err := c.registry(t.Context())
			require.NoError(t, err)
			defer closeRegistry()
			var want v1.Hash
			if mode == "index" {
				idx := mutate.IndexMediaType(empty.Index, types.OCIImageIndex)
				for _, arch := range []string{"amd64", "arm64"} {
					image, err := random.Image(4096, 2)
					require.NoError(t, err)
					idx = mutate.AppendManifests(idx, mutate.IndexAddendum{Add: image,
						Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: arch}}})
				}
				want, err = idx.Digest()
				require.NoError(t, err)
				require.NoError(t, remote.WriteIndex(c.ref, idx, opts...))
			} else {
				image, err := random.Image(4096, 2)
				require.NoError(t, err)
				want, err = image.Digest()
				require.NoError(t, err)
				require.NoError(t, remote.Write(c.ref, image, opts...))
			}
			c.MaxBytes = 128
			require.Error(t, Run(t.Context(), asJSON(t, c)))
			files, err := os.ReadDir(c.Directory)
			require.NoError(t, err)
			require.Empty(t, files)
			c.MaxBytes = 1 << 24
			require.NoError(t, Run(t.Context(), asJSON(t, c)))
			require.NoError(t, Run(t.Context(), asJSON(t, c)))
			files, err = os.ReadDir(c.Directory)
			require.NoError(t, err)
			require.Len(t, files, 1)
			require.Equal(t, want.Hex+".oci.tar", files[0].Name())

			c.Direction = "import"
			c.Digest = want.String()
			c.Repository += "-restored"
			c.Tag = "restored"
			require.NoError(t, Run(t.Context(), asJSON(t, c)))
			restored, err := parse(asJSON(t, c))
			require.NoError(t, err)
			d, err := remote.Get(restored.ref, opts...)
			require.NoError(t, err)
			require.Equal(t, want, d.Digest)
			if mode == "index" {
				idx, err := d.ImageIndex()
				require.NoError(t, err)
				im, err := idx.IndexManifest()
				require.NoError(t, err)
				require.Len(t, im.Manifests, 2)
				for _, desc := range im.Manifests {
					img, err := idx.Image(desc.Digest)
					require.NoError(t, err)
					layers, err := img.Layers()
					require.NoError(t, err)
					require.Len(t, layers, 2)
					for _, layer := range layers {
						blob, err := layer.Compressed()
						require.NoError(t, err)
						_, err = io.Copy(io.Discard, blob)
						blob.Close()
						require.NoError(t, err)
					}
				}
			}
			archive := filepath.Join(c.Directory, files[0].Name())
			f, err := os.OpenFile(archive, os.O_WRONLY, 0)
			require.NoError(t, err)
			_, err = f.WriteAt([]byte("corrupt"), 2560)
			require.NoError(t, err)
			require.NoError(t, f.Close())
			c.Tag = "untrusted"
			require.Error(t, Run(t.Context(), asJSON(t, c)))
			_, err = remote.Get(restored.ref.Context().Tag(c.Tag), opts...)
			require.Error(t, err)
		})
	}
}

func TestRejectWrongPinAndCredentials(t *testing.T) {
	c := setup(t)
	bad := c
	bad.HostKey = "SHA256:" + strings.Repeat("A", 43)
	require.ErrorContains(t, Run(t.Context(), asJSON(t, bad)), "pinned SFTP")
	bad = c
	bad.RobotFile = writeTestFile(t, []byte(`{"username":"robot$test","password":"do-not-log"}`))
	err := Run(t.Context(), asJSON(t, bad))
	require.ErrorContains(t, err, "source tag")
	require.NotContains(t, err.Error(), "do-not-log")
}

func TestNoUnsafeArchiveNames(t *testing.T) {
	for _, name := range []string{"../../bad", "/unsafe", "blobs/sha256/../bad", "index.json"} {
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		header := &tar.Header{Name: name, Mode: 0600}
		if name == "index.json" {
			header.Typeflag = tar.TypeSymlink
			header.Linkname = "/unsafe"
		}
		require.NoError(t, w.WriteHeader(header))
		require.NoError(t, w.Close())
		_, err := unpack(t.Context(), &b, t.TempDir(), v1.Hash{}, 1<<20)
		require.ErrorIs(t, err, invalid)
	}
}

func TestStopDuringHandshake(t *testing.T) {
	c := setup(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	c.Address = l.Addr().String()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan error, 1)
	data := asJSON(t, c)
	go func() { done <- Run(ctx, data) }()
	_ = l.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
	raw, err := l.Accept()
	require.NoError(t, err)
	defer raw.Close()
	stop()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation did not interrupt SSH handshake")
	}
}

func TestCrossOriginTokenRealmRefused(t *testing.T) {
	tr := origin{host: "harbor.example.org"}
	req, err := http.NewRequestWithContext(t.Context(), "GET", "https://other.example.org/service/token", nil)
	require.NoError(t, err)
	_, err = tr.RoundTrip(req)
	require.ErrorContains(t, err, "origin mismatch")
}

func TestExportRejectsMovedSourceTag(t *testing.T) {
	c := setup(t)
	opts, release, err := c.registry(t.Context())
	require.NoError(t, err)
	defer release()
	require.NoError(t, remote.Write(c.ref, empty.Image, opts...))
	c.Digest = "sha256:" + strings.Repeat("0", 64)
	require.ErrorContains(t, Run(t.Context(), asJSON(t, c)), "source tag digest changed")
	contents, err := os.ReadDir(c.Directory)
	require.NoError(t, err)
	require.Empty(t, contents)
}

func TestRejectSymlinkArchive(t *testing.T) {
	c := setup(t)
	c.Direction = "import"
	c.Digest = "sha256:" + strings.Repeat("0", 64)
	archive := filepath.Join(c.Directory, strings.Repeat("0", 64)+".oci.tar")
	require.NoError(t, os.Symlink(c.RobotFile, archive))
	require.ErrorContains(t, Run(t.Context(), asJSON(t, c)), "unsafe")
}

func TestBuildKitInlineConfig(t *testing.T) {
	raw := []byte("{}")
	digest, size, err := v1.SHA256(bytes.NewReader(raw))
	require.NoError(t, err)
	cfg := v1.Descriptor{MediaType: types.MediaType("application/vnd.oci.empty.v1+json"), Digest: digest, Size: size, Data: raw}
	for _, valid := range []bool{true, false} {
		if !valid {
			cfg.Data = []byte("[]")
		}
		doc, err := json.Marshal(v1.Manifest{SchemaVersion: 2, MediaType: types.OCIManifestSchema1, Config: cfg})
		require.NoError(t, err)
		digest, size, err := v1.SHA256(bytes.NewReader(doc))
		require.NoError(t, err)
		err = walk(t.Context(), v1.Descriptor{Digest: digest, Size: size, MediaType: types.OCIManifestSchema1}, func(_ v1.Descriptor, manifest bool) ([]byte, error) {
			if manifest {
				return doc, nil
			}
			return raw, nil
		})
		if valid {
			require.NoError(t, err)
		} else {
			require.ErrorIs(t, err, invalid)
		}
	}
}
