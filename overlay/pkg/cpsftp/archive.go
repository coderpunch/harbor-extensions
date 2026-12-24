// SPDX-License-Identifier: Apache-2.0

package cpsftp

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/pkg/sftp"
)

const (
	maxManifest = 16 << 20
	maxEntries  = 10000
)

var (
	invalid  = errors.New("invalid OCI graph")
	blobPath = regexp.MustCompile(`^blobs/sha256/[a-f0-9]{64}$`)
)

// walk visits descriptors by digest, never by platform selection or an
// artifact-supplied URL. Configs and layers are leaves even for attestations.
func walk(ctx context.Context, root v1.Descriptor, visit func(v1.Descriptor, bool) ([]byte, error)) error {
	type node struct {
		desc     v1.Descriptor
		manifest bool
	}
	pending := []node{{root, true}}
	seen := map[v1.Hash]node{}
	for len(pending) > 0 {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		n := pending[0]
		pending = pending[1:]
		d := n.desc
		if _, err := v1.NewHash(d.Digest.String()); err != nil || d.Size < 0 || len(d.URLs) > 0 ||
			(n.manifest && (d.Size > maxManifest || !(d.MediaType.IsIndex() || d.MediaType.IsImage()))) {
			return invalid
		}
		// BuildKit attestation manifests embed the empty config descriptor.
		// Validate inline bytes before deduplication, even on repeated descriptors.
		if d.Data != nil {
			got, n, err := v1.SHA256(bytes.NewReader(d.Data))
			if err != nil || n != d.Size || got != d.Digest {
				return invalid
			}
		}
		if prior, ok := seen[d.Digest]; ok {
			if prior.manifest != n.manifest || prior.desc.Size != d.Size ||
				(n.manifest && prior.desc.MediaType != d.MediaType) {
				return invalid
			}
			continue
		}
		seen[d.Digest] = n
		data, err := visit(d, n.manifest)
		if err != nil {
			return err
		}
		if !n.manifest {
			continue
		}
		if d.MediaType.IsIndex() {
			var idx v1.IndexManifest
			if json.Unmarshal(data, &idx) != nil || idx.SchemaVersion != 2 || len(idx.Manifests) == 0 ||
				(idx.MediaType != "" && idx.MediaType != d.MediaType) {
				return invalid
			}
			for _, child := range idx.Manifests {
				pending = append(pending, node{child, true})
			}
		} else {
			var img v1.Manifest
			if json.Unmarshal(data, &img) != nil || img.SchemaVersion != 2 || img.Config.Size > maxManifest ||
				(img.MediaType != "" && img.MediaType != d.MediaType) {
				return invalid
			}
			pending = append(pending, node{img.Config, false})
			for _, layer := range img.Layers {
				pending = append(pending, node{layer, false})
			}
		}
		if len(seen)+len(pending) > maxEntries {
			return invalid
		}
	}
	return nil
}

type limitedWriter struct {
	dest io.Writer
	left int64
}

func (w *limitedWriter) Write(buf []byte) (int, error) {
	if int64(len(buf)) > w.left {
		return 0, invalid
	}
	w.left -= int64(len(buf))
	return w.dest.Write(buf)
}

func writeJSON(tw *tar.Writer, name string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: name, Size: int64(len(data)), Mode: 0600}); err != nil {
		return err
	}
	_, err = tw.Write(data)
	return err
}

func (c config) pack(ctx context.Context, w io.Writer, source *remote.Descriptor, opts []remote.Option) error {
	tw := tar.NewWriter(w)
	root := v1.Descriptor{Digest: source.Digest, MediaType: source.MediaType, Size: int64(len(source.Manifest))}
	idx := v1.IndexManifest{SchemaVersion: 2, MediaType: types.OCIImageIndex, Manifests: []v1.Descriptor{root}}
	if err := writeJSON(tw, "oci-layout", map[string]string{"imageLayoutVersion": "1.0.0"}); err != nil {
		return err
	}
	if err := writeJSON(tw, "index.json", idx); err != nil {
		return err
	}
	err := walk(ctx, root, func(d v1.Descriptor, manifest bool) ([]byte, error) {
		if d.Size > c.MaxBytes {
			return nil, invalid
		}
		if err := tw.WriteHeader(&tar.Header{Name: "blobs/sha256/" + d.Digest.Hex, Mode: 0600, Size: d.Size}); err != nil {
			return nil, err
		}
		ref := c.ref.Context().Digest(d.Digest.String())
		var data []byte
		var r io.Reader
		if d.Data != nil {
			data = d.Data
			r = bytes.NewReader(data)
		} else if manifest {
			data = source.Manifest
			if d.Digest != source.Digest {
				child, err := remote.Get(ref, opts...)
				if err != nil {
					return nil, err
				}
				data = child.Manifest
			}
			r = bytes.NewReader(data)
		} else {
			layer, err := remote.Layer(ref, opts...)
			if err != nil {
				return nil, err
			}
			stream, err := layer.Compressed()
			if err != nil {
				return nil, err
			}
			defer stream.Close()
			r = stream
		}
		got, size, err := v1.SHA256(io.TeeReader(cancelReader{ctx, r}, tw))
		if err != nil || got != d.Digest || size != d.Size {
			return nil, invalid
		}
		return data, nil
	})
	if err != nil {
		return err
	}
	return tw.Close()
}

func (c config) export(ctx context.Context, fs *sftp.Client, dst string, source *remote.Descriptor, opts []remote.Option) error {
	tmp := path.Join(c.Directory, ".incoming-"+rand.Text())
	out, err := fs.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_EXCL)
	if err != nil {
		return err
	}
	defer fs.Remove(tmp)
	sum := sha256.New()
	writer := &limitedWriter{io.MultiWriter(out, sum), c.MaxBytes}
	err = out.Chmod(0600)
	if err == nil {
		err = c.pack(ctx, writer, source, opts)
	}
	closeErr := out.Close()
	if err != nil || closeErr != nil {
		return invalid
	}
	check, err := fs.Open(tmp)
	if err != nil {
		return err
	}
	got, size, err := v1.SHA256(io.LimitReader(cancelReader{ctx, check}, c.MaxBytes+1))
	check.Close()
	if err != nil || size != c.MaxBytes-writer.left || got.Hex != hex.EncodeToString(sum.Sum(nil)) || ctx.Err() != nil {
		return invalid
	}
	return fs.Rename(tmp, dst)
}

// unpack accepts only a flat OCI layout. It never creates links, uses tar
// permissions, extracts arbitrary filenames, or publishes unverified bytes.
func unpack(ctx context.Context, src io.Reader, dir string, expected v1.Hash, maxBytes int64) (v1.Descriptor, error) {
	var root v1.Descriptor
	if err := os.MkdirAll(filepath.Join(dir, "blobs", "sha256"), 0700); err != nil {
		return root, err
	}
	reader := tar.NewReader(io.LimitReader(cancelReader{ctx, src}, maxBytes))
	remaining := maxBytes // PAX sparse files can expand beyond their physical size.
	sizes := map[string]int64{}
	for {
		h, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return root, err
		}
		name := strings.TrimPrefix(h.Name, "./")
		if h.Typeflag == tar.TypeDir && (name == "" || name == "blobs/" || name == "blobs/sha256/") {
			continue
		}
		metadata := name == "index.json" || name == "oci-layout"
		if h.Typeflag != tar.TypeReg || (!metadata && !blobPath.MatchString(name)) ||
			(metadata && h.Size > maxManifest) || h.Size < 0 || h.Size > remaining || len(sizes) >= maxEntries+2 {
			return root, invalid
		}
		remaining -= h.Size
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return root, err
		}
		digest, n, err := v1.SHA256(io.TeeReader(reader, f))
		closeErr := f.Close()
		if err != nil || closeErr != nil || n != h.Size || (!metadata && name != "blobs/sha256/"+digest.Hex) {
			return root, invalid
		}
		sizes[name] = n
	}
	marker, err := os.ReadFile(filepath.Join(dir, "oci-layout"))
	var version struct {
		Version string `json:"imageLayoutVersion"`
	}
	if err != nil || json.Unmarshal(marker, &version) != nil || version.Version != "1.0.0" {
		return root, invalid
	}
	data, err := os.ReadFile(filepath.Join(dir, "index.json"))
	var idx v1.IndexManifest
	if err != nil || json.Unmarshal(data, &idx) != nil || idx.SchemaVersion != 2 || len(idx.Manifests) != 1 || idx.Manifests[0].Digest != expected {
		return root, invalid
	}
	root = idx.Manifests[0]
	err = walk(ctx, root, func(d v1.Descriptor, manifest bool) ([]byte, error) {
		name := "blobs/sha256/" + d.Digest.Hex
		n, ok := sizes[name]
		if !ok || n != d.Size {
			return nil, invalid
		}
		delete(sizes, name)
		if manifest {
			return os.ReadFile(filepath.Join(dir, name))
		}
		return nil, nil
	})
	if err != nil || len(sizes) != 2 {
		return root, invalid
	}
	return root, nil
}
