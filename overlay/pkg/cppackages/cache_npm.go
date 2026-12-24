// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"path"
	"strings"

	strict "sigs.k8s.io/json"
)

const npmInstallMedia = "application/vnd.npm.install-v1+json"

// Serve the install fields that a resolver needs. Do not pass through
// registry-specific fields, publisher-supplied URLs or alternative sources.
type cachedNPMVersion struct {
	npmManifest
	CPU        []string `json:"cpu,omitempty"`
	OS         []string `json:"os,omitempty"`
	Libc       []string `json:"libc,omitempty"`
	Bundled    []string `json:"bundleDependencies,omitempty"`
	Deprecated string   `json:"deprecated,omitempty"`
}

type cachedNPMPackage struct {
	Name     string                      `json:"name"`
	Tags     map[string]string           `json:"dist-tags"`
	Versions map[string]cachedNPMVersion `json:"versions"`
}

func (repo repository) npmCache(p string) (cacheRoute, bool) {
	if name, file, ok := strings.Cut(p, "/-/"); ok {
		v, prefix := strings.CutPrefix(file, path.Base(name)+"-")
		v, suffix := strings.CutSuffix(v, ".tgz")
		if npmValidName(name) && prefix && suffix && npmValidVersion(v) {
			return cacheRoute{parent: name}, true
		}
		return cacheRoute{}, false
	}
	if !npmValidName(p) {
		return cacheRoute{}, false
	}
	return cacheRoute{
		accept: npmInstallMedia,
		media:  "application/json",
		index: func(raw []byte) (cacheIndex, error) {
			return repo.npmCacheIndex(p, raw)
		},
	}, true
}

func (repo repository) npmCacheIndex(name string, raw []byte) (cacheIndex, error) {
	var pkg cachedNPMPackage
	if issues, err := strict.UnmarshalStrict(raw, &pkg, strict.DisallowDuplicateFields); err != nil || len(issues) != 0 ||
		pkg.Name != name || len(pkg.Versions) == 0 || pkg.Tags == nil {
		return cacheIndex{}, errIntegrity
	}
	for tag, version := range pkg.Tags {
		if _, ok := pkg.Versions[version]; !ok || !npmValidTag(tag) {
			return cacheIndex{}, errIntegrity
		}
	}
	files := make(map[string]cacheFile, len(pkg.Versions))
	for version, m := range pkg.Versions {
		if m.Name != name || m.Version != version || !npmValidManifest(m.npmManifest) {
			return cacheIndex{}, errIntegrity
		}
		for _, dep := range m.Bundled {
			if !npmValidName(dep) {
				return cacheIndex{}, errIntegrity
			}
		}
		sri, ok := strings.CutPrefix(m.Dist.Integrity, "sha512-")
		digest, err := base64.StdEncoding.Strict().DecodeString(sri)
		if !ok || err != nil || len(digest) != sha512.Size || strings.ContainsAny(sri, "\r\n") {
			return cacheIndex{}, errIntegrity
		}
		// An advertised digest does not authorize an
		// arbitrary request to the same registry with its service credential.
		key := npmTarball(name, version)
		source, err := repo.assetPath(m.Dist.Tarball, name)
		if err != nil || source != key {
			return cacheIndex{}, errIntegrity
		}
		files[key] = cacheFile{path: source, digest: "sha512:" + hex.EncodeToString(digest)}
		m.ID = name + "@" + version
		m.Dist.Tarball = repo.root() + key
		pkg.Versions[version] = m
	}
	data, err := json.Marshal(pkg)
	return cacheIndex{data: data, files: files}, err
}
