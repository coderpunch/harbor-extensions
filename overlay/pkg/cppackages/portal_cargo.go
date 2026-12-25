// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/pelletier/go-toml/v2"
)

const portalReadmeLimit = 64 << 10

func (repo repository) portalCargo(ctx context.Context, store nativeStore, pkg *portalPackage, version string) error {
	shard := cargoIndexPath(pkg.Name)
	if shard == "" {
		return errPortalSelector
	}
	index, err := repo.portalIndex(ctx, store, shard, ".meta/"+shard, cargoMaxIndex)
	if err != nil {
		return err
	}
	releases, err := parseCargoIndex(shard, index)
	if err != nil || len(releases) == 0 || len(releases) > portalVersionLimit {
		return errIntegrity
	}
	pkg.Name = releases[0].Name
	var selected cargoRelease
	for _, e := range releases {
		pkg.Versions = append(pkg.Versions, portalVersion{Version: e.Version, Yanked: e.Yanked})
		// The sparse index is in publication order. Prefer the newest
		// non-yanked publication, unless the caller chose a specific version.
		if version == e.Version || version == "" && (selected.Yanked == nil || *selected.Yanked || !*e.Yanked) {
			selected = e
		}
	}
	if selected.Version == "" {
		return errMissing
	}
	slices.Reverse(pkg.Versions)
	pkg.Version = selected.Version
	path := "crates/" + pkg.Name + "/" + selected.Version + "/download"
	if repo.Upstream != nil {
		path = repo.cachePrefix() + path
	}
	object, err := store.info(ctx, path)
	if repo.Upstream != nil && errors.Is(err, errMissing) {
		// The package client may have warmed only the index.
		return nil
	}
	if err != nil {
		return err
	}
	if object.Digest != "sha256:"+selected.Checksum {
		return errIntegrity
	}
	if object.Size > cargoMaxCrate {
		return nil
	}
	var crate bytes.Buffer
	crate.Grow(int(object.Size))
	if err := store.read(ctx, path, object, &crate); err != nil {
		return err
	}
	pkg.Readme, err = portalCargoReadme(ctx, crate.Bytes(), pkg.Name, pkg.Version)
	return err
}

// Read only regular files inside the package, without extracting the tarball.
// A second bounded pass handles a manifest-specified README anywhere in the tar
// regardless of file order. Never resolve links or consult the host filesystem.
func portalCargoReadme(ctx context.Context, crate []byte, name, version string) (string, error) {
	root := name + "-" + version + "/"
	visit := func(files map[string]int64) (map[string][]byte, error) {
		input := bytes.NewReader(crate)
		gz, err := gzip.NewReader(input)
		if err != nil {
			return nil, errIntegrity
		}
		defer gz.Close()
		gz.Multistream(false)
		limit := &io.LimitedReader{R: gz, N: cargoMaxUnpacked + 1}
		reader := tar.NewReader(limit)
		found := map[string][]byte{}
		for i := 0; i < 16384; i++ {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			h, err := reader.Next()
			if err == io.EOF {
				// Validate the checksum and expansion bound even if tar has
				// finished reading before the compressed stream ends.
				if _, err := io.Copy(io.Discard, limit); err != nil || limit.N <= 0 || input.Len() != 0 {
					return nil, errIntegrity
				}
				return found, nil
			}
			if err != nil {
				return nil, errIntegrity
			}
			f, ok := strings.CutPrefix(h.Name, root)
			if !ok || files[f] == 0 || h.Typeflag != tar.TypeReg || h.Size > files[f] {
				continue
			}
			if _, duplicate := found[f]; duplicate {
				return nil, errIntegrity
			}
			b, err := io.ReadAll(io.LimitReader(reader, files[f]+1))
			if err != nil || int64(len(b)) != h.Size {
				return nil, errIntegrity
			}
			found[f] = b
		}
		return nil, errIntegrity
	}
	files := map[string]int64{"Cargo.toml": cargoMaxMetadata, "README.md": portalReadmeLimit, "README.txt": portalReadmeLimit, "README": portalReadmeLimit}
	first, err := visit(files)
	if err != nil {
		return "", err
	}
	var doc struct {
		Package struct {
			Name    string `toml:"name"`
			Version string `toml:"version"`
			Readme  any    `toml:"readme"`
		} `toml:"package"`
	}
	if toml.Unmarshal(first["Cargo.toml"], &doc) != nil || doc.Package.Name != name || doc.Package.Version != version {
		return "", errIntegrity
	}
	var content []byte
	switch value := doc.Package.Readme.(type) {
	case string:
		path := strings.TrimPrefix(value, "./")
		if path == "." || !fs.ValidPath(path) || strings.Contains(path, "\\") || strings.ContainsRune(path, '\x00') {
			return "", nil
		}
		if _, known := files[path]; !known {
			first, err = visit(map[string]int64{path: portalReadmeLimit})
			if err != nil {
				return "", err
			}
		}
		content = first[path]
	case bool, nil:
		if value == false {
			return "", nil
		}
		for _, path := range []string{"README.md", "README.txt", "README"} {
			if data, ok := first[path]; ok {
				content = data
				break
			}
		}
	default:
		return "", nil
	}
	if len(content) > portalReadmeLimit || !utf8.Valid(content) || bytes.IndexByte(content, 0) >= 0 {
		return "", nil
	}
	return string(content), nil
}
