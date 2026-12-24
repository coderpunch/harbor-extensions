// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path"
	"regexp"
	"strings"

	strict "sigs.k8s.io/json"
)

var pypiAPIVersion = regexp.MustCompile(`^1\.[0-9]+$`)

// Publish the PEP 691 v1.0 subset. Drop extension fields like provenance and
// core-metadata links so pip only fetches files that this index authenticates.
type cachedPyPIProject struct {
	Meta struct {
		APIVersion string `json:"api-version"`
	} `json:"meta"`
	Name  string `json:"name"`
	Files []struct {
		pypiFile
		Yanked any `json:"yanked,omitempty"`
	} `json:"files"`
}

func pypiCacheFilename(name, filename string) bool {
	if strings.HasSuffix(filename, ".whl") {
		parts := strings.Split(filename, "-")
		return len(parts) >= 5 && pypiValidFile(name, parts[1], filename, "bdist_wheel", parts[len(parts)-3])
	}
	stem := strings.TrimSuffix(strings.TrimSuffix(filename, ".tar.gz"), ".zip")
	version := stem[strings.LastIndexByte(stem, '-')+1:]
	return pypiValidFile(name, version, filename, "sdist", "source")
}

func (repo repository) pypiCache(p string) (cacheRoute, bool) {
	if suffix, ok := strings.CutPrefix(p, "packages/"); ok {
		name, filename, _ := strings.Cut(suffix, "/")
		if name == pypiNormalized(name) && pypiCacheFilename(name, filename) {
			return cacheRoute{parent: "simple/" + name + "/"}, true
		}
		return cacheRoute{}, false
	}
	suffix, ok := strings.CutPrefix(p, "simple/")
	name := strings.TrimSuffix(suffix, "/")
	if !ok || !pypiName.MatchString(name) {
		return cacheRoute{}, false
	}
	name = pypiNormalized(name)
	return cacheRoute{
		path:   "simple/" + name + "/",
		accept: pypiMedia,
		media:  pypiMedia,
		index: func(raw []byte) (cacheIndex, error) {
			return repo.pypiCacheIndex(name, raw)
		},
	}, true
}

func (repo repository) pypiCacheIndex(name string, raw []byte) (cacheIndex, error) {
	var pkg cachedPyPIProject
	if issues, err := strict.UnmarshalStrict(raw, &pkg, strict.DisallowDuplicateFields); err != nil || len(issues) != 0 ||
		!pypiAPIVersion.MatchString(pkg.Meta.APIVersion) || !pypiName.MatchString(pkg.Name) ||
		pypiNormalized(pkg.Name) != name || pkg.Files == nil {
		return cacheIndex{}, errIntegrity
	}
	pkg.Meta.APIVersion = "1.0"
	pkg.Name = name
	index := "simple/" + name + "/"
	files := make(map[string]cacheFile, len(pkg.Files))
	for i := range pkg.Files {
		f := &pkg.Files[i]
		switch f.Yanked.(type) {
		case bool, string, nil:
		default:
			return cacheIndex{}, errIntegrity
		}
		key := pypiFilePath(name, f.Filename)
		if _, dup := files[key]; dup || !pypiCacheFilename(name, f.Filename) || len(f.RequiresPython) > 512 {
			return cacheIndex{}, errIntegrity
		}
		digest := strings.ToLower(f.Hashes["sha256"])
		rawURL, fragment, hasFragment := strings.Cut(f.URL, "#")
		if _, err := hex.DecodeString(digest); err != nil || len(digest) != sha256.Size*2 ||
			hasFragment && fragment != "sha256="+digest {
			return cacheIndex{}, errIntegrity
		}
		source, err := repo.assetPath(rawURL, index)
		if err != nil || path.Base(source) != f.Filename || strings.HasSuffix(source, "/") {
			return cacheIndex{}, errIntegrity
		}
		// A shared origin can have privileged APIs adjacent to /simple/.
		// For other layouts an operator must pin a separate assets prefix.
		if repo.Upstream.AssetsURL == "" && source != index+f.Filename && !strings.HasPrefix(source, "packages/") {
			return cacheIndex{}, errIntegrity
		}
		files[key] = cacheFile{path: source, digest: "sha256:" + digest}
		f.URL = repo.root() + key
		f.Hashes = map[string]string{"sha256": digest}
	}
	data, err := json.Marshal(pkg)
	return cacheIndex{data: data, files: files}, err
}
