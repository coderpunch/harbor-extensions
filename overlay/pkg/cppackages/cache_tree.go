// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"io"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/Masterminds/semver/v3"
)

// These formats use fixed tree layouts. Never interpret a URL in a POM,
// formula, or module as another upstream. Keep signed bytes and sidecars
// intact so native clients can apply their own trust and checksum policies.
func (repo repository) validCachePath(name string) bool {
	return validPath(name) || repo.Format == "homebrew" && repo.Upstream != nil && validBrewBlobPath(name)
}

func (repo repository) treeCache(name string) (cacheRoute, bool) {
	if !repo.validCachePath(name) || strings.HasSuffix(name, "/") {
		return cacheRoute{}, false
	}
	switch repo.Format {
	case "go":
		if repo.Upstream != nil && repo.Upstream.SumDB != nil && strings.HasPrefix(name, "sumdb/") {
			return repo.Upstream.SumDB.route(name)
		}
		return goTree(name)
	case "maven":
		return mavenTree(name)
	case "homebrew":
		return brewTree(name)
	}
	return cacheRoute{}, false
}

type treeCheck func([]byte) bool

func treeIndex(media string, valid treeCheck) cacheRoute {
	return cacheRoute{media: media, index: func(raw []byte) (cacheIndex, error) {
		if !valid(raw) {
			return cacheIndex{}, errIntegrity
		}
		return cacheIndex{data: raw}, nil
	}}
}

func treeMetadata(limit int64, valid treeCheck) cacheRoute {
	return cacheRoute{validate: func(f *os.File, n int64) error {
		if n < 1 || n > limit {
			return errIntegrity
		}
		raw := make([]byte, n)
		if _, err := io.ReadFull(f, raw); err != nil || !valid(raw) {
			return errIntegrity
		}
		return nil
	}}
}

// Reject obvious error documents in a successful HTTP response. This
// deliberately avoids decompressing large, untrusted archives in Core.
func treeArchive(magic string) cacheRoute {
	return cacheRoute{validate: func(f *os.File, n int64) error {
		prefix := make([]byte, len(magic))
		if _, err := io.ReadFull(f, prefix); err != nil || n <= int64(len(prefix)) || string(prefix) != magic {
			return errIntegrity
		}
		return nil
	}}
}

var (
	goProxyDomain = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*\.[a-z0-9-]+$`)
	goProxyModule = regexp.MustCompile(`^([a-z0-9._~/-]|![a-z])+$`)
	goProxyUpper  = regexp.MustCompile(`![a-z]`)
)

func goProxyVersion(v string) bool {
	if !strings.HasPrefix(v, "v") || len(v) > 255 {
		return false
	}
	parsed, err := semver.StrictNewVersion(v[1:])
	return err == nil && (parsed.Metadata() == "" || parsed.Metadata() == "incompatible")
}

func goProxyInfo(want string) treeCheck {
	return func(raw []byte) bool {
		var info struct{ Version string }
		return json.Unmarshal(raw, &info) == nil && goProxyVersion(info.Version) && (want == "" || info.Version == want)
	}
}

func goTree(name string) (cacheRoute, bool) {
	module, endpoint, ok := strings.Cut(name, "/@")
	domain, _, _ := strings.Cut(module, "/")
	if !ok || !goProxyDomain.MatchString(domain) || !goProxyModule.MatchString(module) {
		return cacheRoute{}, false
	}
	switch endpoint {
	case "latest":
		return treeIndex("application/json", goProxyInfo("")), true
	case "v/list":
		return treeIndex("text/plain", func(raw []byte) bool {
			for line := range bytes.SplitSeq(raw, []byte("\n")) {
				if line = bytes.TrimSpace(line); len(line) > 0 && !goProxyVersion(string(line)) {
					return false
				}
			}
			return true
		}), true
	}
	file, ok := strings.CutPrefix(endpoint, "v/")
	ext := path.Ext(file)
	version := strings.TrimSuffix(file, ext)
	if !ok || strings.ToLower(version) != version {
		return cacheRoute{}, false
	}
	version = goProxyUpper.ReplaceAllStringFunc(version, func(s string) string { return strings.ToUpper(s[1:]) })
	if !goProxyVersion(version) {
		return cacheRoute{}, false
	}
	switch ext {
	case ".info":
		route := treeMetadata(1<<20, goProxyInfo(version))
		route.media = "application/json"
		return route, true
	case ".mod":
		return treeMetadata(16<<20, func(raw []byte) bool {
			for line := range bytes.SplitSeq(raw, []byte("\n")) {
				line = bytes.TrimSpace(line)
				if bytes.HasPrefix(line, []byte("module ")) || bytes.HasPrefix(line, []byte("module\t")) {
					return true
				}
			}
			return false
		}), true
	case ".zip":
		return treeArchive("PK\x03\x04"), true
	}
	return cacheRoute{}, false
}

var (
	mavenPath       = regexp.MustCompile(`^[A-Za-z0-9_.+/-]+$`)
	mavenChecksums  = map[string]int{".sha512": 128, ".sha256": 64, ".sha1": 40, ".md5": 32}
	mavenSnapshot   = regexp.MustCompile(`^[0-9]{8}\.[0-9]{6}-[0-9]+`)
	mavenClassifier = regexp.MustCompile(`^-[a-zA-Z0-9][a-zA-Z0-9+_.-]*$`)
)

func mavenXML(root string) treeCheck {
	return func(raw []byte) bool {
		var doc struct{ XMLName xml.Name }
		return xml.Unmarshal(raw, &doc) == nil && doc.XMLName.Local == root
	}
}

func mavenTree(name string) (cacheRoute, bool) {
	if !mavenPath.MatchString(name) {
		return cacheRoute{}, false
	}
	parts := strings.Split(name, "/")
	n := len(parts)
	file := parts[n-1]
	checksum := mavenChecksums[path.Ext(file)]
	var check treeCheck
	if checksum > 0 {
		file = strings.TrimSuffix(file, path.Ext(file))
		check = func(raw []byte) bool {
			hash := strings.TrimSpace(string(raw))
			if len(hash) != checksum {
				return false
			}
			_, err := hex.DecodeString(hash)
			return err == nil
		}
	}
	if file == "maven-metadata.xml" && n >= 2 {
		if check != nil {
			return treeIndex("text/plain", check), true
		}
		return treeIndex("application/xml", mavenXML("metadata")), true
	}
	if n < 4 {
		return cacheRoute{}, false
	}

	// Versioned artifacts include classifiers and unique timestamped
	// snapshots. A fixed -SNAPSHOT payload would poison an immutable key.
	artifact, version := parts[n-3], parts[n-2]
	if base, snapshot := strings.CutSuffix(version, "-SNAPSHOT"); snapshot {
		stamp := mavenSnapshot.FindString(strings.TrimPrefix(file, artifact+"-"+base+"-"))
		if stamp == "" {
			return cacheRoute{}, false
		}
		version = base + "-" + stamp
	}
	file, signed := strings.CutSuffix(file, ".asc")
	ext := path.Ext(file)
	classifier, ok := strings.CutPrefix(strings.TrimSuffix(file, ext), artifact+"-"+version)
	if !ok || classifier != "" && !mavenClassifier.MatchString(classifier) {
		return cacheRoute{}, false
	}
	var route cacheRoute
	switch ext {
	case ".pom":
		route = treeMetadata(8<<20, mavenXML("project"))
	case ".jar", ".war", ".aar", ".ear", ".zip":
		route = treeArchive("PK\x03\x04")
	case ".module":
		route = treeMetadata(8<<20, json.Valid)
	default:
		return cacheRoute{}, false
	}
	switch {
	case check != nil:
		route = treeMetadata(512, check)
	case signed:
		route = treeMetadata(1<<20, func(raw []byte) bool {
			return bytes.HasPrefix(raw, []byte("-----BEGIN PGP SIGNATURE-----"))
		})
	}
	return route, true
}

var (
	brewMetadata = regexp.MustCompile(`^(api/)?(bottles|(formula|cask)(_tap_migrations)?(\.jws)?|(formula|cask)/[a-z0-9][a-z0-9_@+.-]*)\.json$`)
	brewBottle   = regexp.MustCompile(`^(bottles/)?[a-z0-9][a-z0-9@+_.-]*--?[a-zA-Z0-9][a-zA-Z0-9+_.-]*\.[a-z0-9_]+\.bottle(\.[0-9]+)?\.tar\.gz$`)
)

func brewTree(name string) (cacheRoute, bool) {
	switch {
	case brewMetadata.MatchString(name):
		return treeIndex("application/json", func(raw []byte) bool {
			body := bytes.TrimSpace(raw)
			if !json.Valid(body) || (body[0] != '{' && body[0] != '[') {
				return false
			}
			if strings.HasSuffix(name, ".jws.json") {
				var signed struct {
					Payload    string
					Signatures []struct{ Signature string }
				}
				return json.Unmarshal(body, &signed) == nil && signed.Payload != "" && len(signed.Signatures) > 0 && signed.Signatures[0].Signature != ""
			}
			return true
		}), true
	case brewBottle.MatchString(name):
		return treeArchive("\x1f\x8b\x08"), true
	}
	return brewOCI(name)
}
