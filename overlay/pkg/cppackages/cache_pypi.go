// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"

	strict "sigs.k8s.io/json"
)

var pypiAPIVersion = regexp.MustCompile(`^1\.[0-9]+$`)

// PEP 658 and PEP 714 permit a boolean when a hash is unavailable.
// Leave those links out so the client can read metadata from the archive.
type pypiSidecar string

// Distinguish a boolean or hashless advertisement from an omitted alias.
const pypiUnpinned pypiSidecar = "unpinned"

func (s *pypiSidecar) UnmarshalJSON(raw []byte) error {
	*s = pypiUnpinned
	if bytes.Equal(raw, []byte("true")) || bytes.Equal(raw, []byte("false")) {
		return nil
	}
	var hashes map[string]string
	if issues, err := strict.UnmarshalStrict(raw, &hashes, strict.DisallowDuplicateFields); err != nil || len(issues) != 0 {
		return errIntegrity
	}
	if sum, ok := hashes["sha256"]; ok {
		return s.set(sum)
	}
	return nil
}

func (s *pypiSidecar) set(digest string) error {
	if _, err := hex.DecodeString(digest); err != nil || len(digest) != sha256.Size*2 {
		return errIntegrity
	}
	*s = pypiSidecar(strings.ToLower(digest))
	return nil
}

func (s pypiSidecar) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]string{"sha256": string(s)})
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
		if name == pypiNormalized(name) && pypiCacheFilename(name, strings.TrimSuffix(filename, ".metadata")) {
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
		accept: pypiAccept,
		media:  pypiMedia,
		index: func(raw []byte) (cacheIndex, error) {
			return repo.pypiCacheIndex(name, raw, pypiMedia)
		},
	}, true
}

func (repo repository) pypiCacheIndex(name string, raw []byte, media string) (cacheIndex, error) {
	var pkg pypiProject
	if !utf8.Valid(raw) || len(raw) > cacheIndexLimit {
		return cacheIndex{}, errIntegrity
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	// Cache entries store the unmodified source, including pre-upgrade JSON.
	// Never interpret a malformed JSON document as HTML.
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("<")) {
		var err error
		pkg, err = parsePyPIHTML(name, raw)
		if err != nil {
			return cacheIndex{}, err
		}
	} else if issues, err := strict.UnmarshalStrict(raw, &pkg, strict.DisallowDuplicateFields); err != nil || len(issues) != 0 {
		return cacheIndex{}, errIntegrity
	}
	if !pypiAPIVersion.MatchString(pkg.Meta.APIVersion) || !pypiName.MatchString(pkg.Name) ||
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
		case bool, nil:
		case string:
			if f.Yanked == "" {
				f.Yanked = true
			}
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
		// Static simple indexes commonly refer to the adjacent packages
		// tree using exactly this relative prefix. Resolve only this spelling
		// from our fixed two-level index. All remaining segments still pass
		// the same asset origin, prefix and decoded path checks.
		if rawURL == "./"+f.Filename {
			rawURL = f.Filename
		} else if strings.HasPrefix(rawURL, "../../packages/") {
			rawURL = repo.Upstream.base.String() + rawURL[len("../../"):]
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
		// The sidecar can only be the already validated payload path
		// plus a fixed extension. Never accept a separate target URL.
		if f.Metadata == "" {
			f.Metadata = f.LegacyMetadata
		}
		if f.LegacyMetadata != "" && f.LegacyMetadata != f.Metadata {
			return cacheIndex{}, errIntegrity
		}
		if f.Metadata == pypiUnpinned {
			f.Metadata, f.LegacyMetadata = "", ""
		}
		if f.Metadata != "" {
			f.LegacyMetadata = f.Metadata
			files[key+".metadata"] = cacheFile{path: source + ".metadata", digest: "sha256:" + string(f.Metadata)}
		}
		f.URL = repo.root() + key
		f.Hashes = map[string]string{"sha256": digest}
	}
	data, err := pkg.render(media)
	return cacheIndex{data: data, files: files}, err
}
