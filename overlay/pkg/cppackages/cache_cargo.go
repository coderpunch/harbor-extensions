// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"path"
	"strings"

	"github.com/Masterminds/semver/v3"
	strict "sigs.k8s.io/json"
)

func (repo repository) cargoCache(key string) (cacheRoute, bool) {
	if key == "config.json" {
		// Never let a remote dl or api field choose where Cargo sends credentials.
		cfg, _ := json.Marshal(map[string]any{"dl": repo.root() + "crates", "api": strings.TrimSuffix(repo.root(), "/"), "auth-required": true})
		return cacheRoute{media: "application/json", local: cfg}, true
	}
	if key != "" && key == cargoIndexPath(path.Base(key)) {
		return cacheRoute{media: "application/x-ndjson", index: func(data []byte) (cacheIndex, error) {
			return repo.cargoCacheIndex(key, data)
		}}, true
	}
	parts := strings.Split(key, "/")
	if len(parts) != 4 || parts[0] != "crates" || parts[3] != "download" || !cargoName.MatchString(parts[1]) || !cargoCacheVersion(parts[2]) {
		return cacheRoute{}, false
	}
	return cacheRoute{parent: cargoIndexPath(parts[1])}, true
}

func cargoCacheVersion(s string) bool {
	if len(s) > 128 {
		return false
	}
	_, err := semver.StrictNewVersion(s)
	return err == nil
}

// Keep upstream features, publication times and dependency defaults intact.
// Only same-index dependencies are supported. The checksum for every version
// comes from the corresponding row, including yanked but locked releases.
func (repo repository) cargoCacheIndex(key string, data []byte) (cacheIndex, error) {
	if len(data) == 0 || len(data) > cargoMaxIndex {
		return cacheIndex{}, errIntegrity
	}
	index := cacheIndex{data: data, files: make(map[string]cacheFile)}
	versions := make(map[string]bool)
	var name string
	for row := range bytes.Lines(data) {
		var e cargoEntry
		issues, err := strict.UnmarshalStrict(row, &e, strict.DisallowDuplicateFields)
		if err != nil || len(issues) > 0 || cargoIndexPath(e.Name) != key || name != "" && name != e.Name ||
			!cargoCacheVersion(e.Version) || len(e.Checksum) != 64 || e.Deps == nil {
			return cacheIndex{}, errIntegrity
		}
		if _, err := hex.DecodeString(e.Checksum); err != nil {
			return cacheIndex{}, errIntegrity
		}
		for _, d := range e.Deps {
			if d.Registry != nil || !cargoName.MatchString(d.Name) || d.Package != "" && !cargoName.MatchString(d.Package) || strings.TrimSpace(d.Req) == "" {
				return cacheIndex{}, errIntegrity
			}
		}
		version, _, _ := strings.Cut(e.Version, "+")
		if versions[version] {
			return cacheIndex{}, errIntegrity
		}
		name, versions[version] = e.Name, true
		local := "crates/" + name + "/" + e.Version + "/download"
		remote := local
		if repo.Upstream.AssetsURL != "" {
			remote = name + "/" + name + "-" + e.Version + ".crate"
		}
		index.files[local] = cacheFile{path: remote, digest: "sha256:" + strings.ToLower(e.Checksum)}
	}
	return index, nil
}
