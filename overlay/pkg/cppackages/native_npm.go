// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"
	strict "sigs.k8s.io/json"
)

const (
	npmBodyLimit    = 24 << 20
	npmArchiveLimit = 128 << 20
	npmIndexLimit   = 4 << 20
)

var npmTag = regexp.MustCompile("^[a-zA-Z][a-zA-Z0-9._-]{0,63}$")

// Keep the registry-generated dist fields separate from package.json. In
// particular, a publisher cannot select the URL from which clients fetch.
type npmDist struct {
	Integrity string `json:"integrity"`
	Tarball   string `json:"tarball,omitempty"`
}

type npmManifest struct {
	ID           string            `json:"_id,omitempty"`
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Description  string            `json:"description,omitempty"`
	Dependencies map[string]string `json:"dependencies,omitempty"`
	Optional     map[string]string `json:"optionalDependencies,omitempty"`
	Peers        map[string]string `json:"peerDependencies,omitempty"`
	PeerMeta     map[string]struct {
		Optional bool `json:"optional"`
	} `json:"peerDependenciesMeta,omitempty"`
	Engines          map[string]string `json:"engines,omitempty"`
	Bin              map[string]string `json:"bin,omitempty"`
	HasInstallScript bool              `json:"hasInstallScript,omitempty"`
	Dist             npmDist           `json:"dist"`
}

type npmIndex struct {
	Name     string                 `json:"name"`
	Tags     map[string]string      `json:"dist-tags"`
	Versions map[string]npmManifest `json:"versions"`
	Time     map[string]string      `json:"time"`
}

func npmValidName(name string) bool {
	switch name {
	case "node_modules", "favicon.ico", "__proto__", "constructor", "prototype":
		return false
	}
	return len(name) <= 214 && validPath(name) && npmName.MatchString(name)
}

func npmValidVersion(v string) bool {
	if len(v) > 128 {
		return false
	}
	_, err := semver.StrictNewVersion(v)
	return err == nil
}

func npmValidTag(name string) bool {
	return npmTag.MatchString(name) && name != "constructor" && name != "prototype"
}

func npmValidManifest(m npmManifest) bool {
	if !npmValidName(m.Name) || !npmValidVersion(m.Version) {
		return false
	}
	// Support registry dependencies and dist-tags, never alternate network,
	// Git or filesystem sources in package resolution metadata.
	for _, deps := range []map[string]string{m.Dependencies, m.Optional, m.Peers} {
		for k, v := range deps {
			if !npmValidName(k) || len(v) > 256 || strings.ContainsAny(v, "\\/:@%") {
				return false
			}
		}
	}
	for name, file := range m.Bin {
		file = strings.TrimPrefix(file, "./")
		if !npmValidName(name) || strings.Contains(name, "/") || file == "." || !fs.ValidPath(file) || strings.ContainsAny(file, "\\:") {
			return false
		}
	}
	return true
}

// Validate the archive without extracting it. Bound expansion, member count
// and package.json independently of the base64 envelope.
func npmArchive(data []byte) (npmManifest, bool) {
	reader := bytes.NewReader(data)
	gz, err := gzip.NewReader(reader)
	if err != nil {
		return npmManifest{}, false
	}
	defer gz.Close()
	gz.Multistream(false)
	limit := &io.LimitedReader{R: gz, N: npmArchiveLimit + 1}
	tr := tar.NewReader(limit)
	var m npmManifest
	found := false
	remaining := int64(npmArchiveLimit)
	seen := make(map[string]bool)
	for i := 0; i < 16384; i++ {
		h, err := tr.Next()
		if err == io.EOF {
			// Force gzip footer/CRC validation, including when tar stopped at padding.
			_, err = io.Copy(io.Discard, limit)
			return m, err == nil && found && limit.N > 0 && reader.Len() == 0 && npmValidManifest(m)
		}
		if err != nil || h.Size < 0 || h.Size > remaining || len(h.Name) > 1024 || !strings.HasPrefix(h.Name, "package/") ||
			!fs.ValidPath(strings.TrimSuffix(h.Name, "/")) ||
			strings.Contains(h.Name, "\\") || h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeDir {
			return m, false
		}
		remaining -= h.Size
		key := strings.TrimSuffix(h.Name, "/")
		if seen[key] {
			return m, false
		}
		seen[key] = true
		if h.Name != "package/package.json" {
			continue
		}
		if found || h.Size <= 0 || h.Size > 1<<20 {
			return m, false
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			return m, false
		}
		var fields struct {
			Name    string            `json:"name"`
			Private bool              `json:"private"`
			Bin     json.RawMessage   `json:"bin"`
			Scripts map[string]string `json:"scripts"`
		}
		if issues, err := strict.UnmarshalStrict(b, &fields, strict.DisallowDuplicateFields); err != nil || len(issues) > 0 || fields.Private {
			return m, false
		}
		// Both bin encodings are valid. Normalize a string to the package's
		// unscoped command name before storing the manifest.
		var obj map[string]json.RawMessage
		if json.Unmarshal(b, &obj) != nil {
			return m, false
		}
		delete(obj, "bin")
		delete(obj, "dist")
		delete(obj, "_id")
		body, err := json.Marshal(obj)
		if err != nil || strict.UnmarshalCaseSensitivePreserveInts(body, &m) != nil {
			return m, false
		}
		if len(fields.Bin) > 0 {
			var file string
			if json.Unmarshal(fields.Bin, &file) == nil && file != "" {
				m.Bin = map[string]string{path.Base(fields.Name): file}
			} else if json.Unmarshal(fields.Bin, &m.Bin) != nil {
				return m, false
			}
		}
		m.HasInstallScript = fields.Scripts["preinstall"] != "" || fields.Scripts["install"] != "" || fields.Scripts["postinstall"] != ""
		found = true
	}
	return m, false
}

type npmAttachment struct {
	Data   []byte `json:"data"`
	Length int    `json:"length"`
}

func npmParse(name string, b []byte) (npmManifest, string, []byte, bool) {
	var doc struct {
		Name     string            `json:"name"`
		Tags     map[string]string `json:"dist-tags"`
		Versions map[string]struct {
			Name    string  `json:"name"`
			Version string  `json:"version"`
			Dist    npmDist `json:"dist"`
		} `json:"versions"`
		Files map[string]npmAttachment `json:"_attachments"`
	}
	if issues, err := strict.UnmarshalStrict(b, &doc, strict.DisallowDuplicateFields); err != nil || len(issues) > 0 ||
		doc.Name != name || len(doc.Versions) != 1 || len(doc.Tags) != 1 || len(doc.Files) != 1 {
		return npmManifest{}, "", nil, false
	}
	for tag, version := range doc.Tags {
		requested := doc.Versions[version]
		if !npmValidTag(tag) || !npmValidVersion(version) || requested.Name != name || requested.Version != version {
			break
		}
		filename := name + "-" + version + ".tgz"
		blob, ok := doc.Files[filename]
		if !ok {
			blob = doc.Files[path.Base(filename)]
		}
		if blob.Length <= 0 || blob.Length != len(blob.Data) {
			break
		}
		// Require modern npm SRI, independent of any legacy shasum.
		h := sha512.Sum512(blob.Data)
		dist := npmDist{Integrity: "sha512-" + base64.StdEncoding.EncodeToString(h[:])}
		if requested.Dist.Integrity != dist.Integrity {
			break
		}
		m, ok := npmArchive(blob.Data)
		if !ok || m.Name != name || m.Version != version {
			break
		}
		m.ID = name + "@" + version
		m.Dist = dist
		return m, tag, blob.Data, true
	}
	return npmManifest{}, "", nil, false
}

func npmTarball(name, version string) string {
	return name + "/-/" + path.Base(name) + "-" + version + ".tgz"
}

func npmResponse(w http.ResponseWriter, r *http.Request, status int, body []byte) bool {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", "attachment")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
	return true
}

func serveNPM(w http.ResponseWriter, r *http.Request, name, baseURL string, store packageStore) bool {
	fail := func(status int) bool {
		return npmResponse(w, r, status, []byte(`{"error":"`+http.StatusText(status)+`"}`))
	}
	write := r.Method == http.MethodPut
	var selector string
	if !npmValidName(name) {
		if write {
			return fail(400)
		}
		// A scoped package name already contains one slash. Only split off a
		// version or dist-tag when the entire suffix is not itself a name.
		i := strings.LastIndexByte(name, '/')
		if i <= 0 || !npmValidName(name[:i]) {
			return false
		}
		name, selector = name[:i], name[i+1:]
		if !npmValidVersion(selector) && !npmValidTag(selector) {
			return false
		}
	}
	key := ".meta/npm/" + name + ".json"
	ctx := r.Context()
	raw, err := store.Load(ctx, key, npmIndexLimit)
	idx := npmIndex{Name: name, Tags: map[string]string{}, Versions: map[string]npmManifest{}, Time: map[string]string{}}
	if errors.Is(err, errMissing) {
		if !write {
			return false
		}
	} else if err != nil || json.Unmarshal(raw, &idx) != nil || idx.Name != name || idx.Versions == nil || idx.Tags == nil || idx.Time == nil {
		return fail(502)
	}
	for tag, v := range idx.Tags {
		if _, ok := idx.Versions[v]; !ok || !npmValidTag(tag) {
			return fail(502)
		}
	}
	for v, m := range idx.Versions {
		hash, err := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(m.Dist.Integrity, "sha512-"))
		if err != nil || len(hash) != sha512.Size || !strings.HasPrefix(m.Dist.Integrity, "sha512-") ||
			m.Name != name || m.Version != v || m.ID != name+"@"+v || !npmValidManifest(m) {
			return fail(502)
		}
		if write {
			m.Dist.Tarball = ""
		} else {
			m.Dist.Tarball = baseURL + npmTarball(name, v)
		}
		idx.Versions[v] = m
	}
	if !write {
		var response any = idx
		if selector != "" {
			if v, ok := idx.Tags[selector]; ok {
				selector = v
			}
			selected, ok := idx.Versions[selector]
			if !ok {
				return fail(404)
			}
			response = selected
		}
		b, err := json.Marshal(response)
		if err != nil {
			return fail(502)
		}
		return npmResponse(w, r, 200, b)
	}
	if r.ContentLength > npmBodyLimit {
		return fail(413)
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, npmBodyLimit+1))
	if err != nil {
		return fail(400)
	}
	if len(b) > npmBodyLimit {
		return fail(413)
	}
	m, tag, data, ok := npmParse(name, b)
	if !ok {
		return fail(400)
	}
	if _, exists := idx.Versions[m.Version]; exists {
		return fail(409)
	}
	idx.Versions[m.Version] = m
	idx.Tags[tag] = m.Version
	idx.Time[m.Version] = time.Now().UTC().Format(time.RFC3339Nano)
	out, err := json.Marshal(idx)
	if err != nil || len(out) > npmIndexLimit {
		return fail(507)
	}
	// Publish the immutable payload before making it discoverable. An exact
	// retry can resume if the index write previously failed.
	tarball := npmTarball(name, m.Version)
	if err := store.Save(ctx, tarball, data, false); err != nil {
		if !errors.Is(err, errConflict) {
			return fail(502)
		}
		existing, err := store.Load(ctx, tarball, npmBodyLimit)
		if err != nil || !bytes.Equal(existing, data) {
			return fail(409)
		}
	}
	if err := store.Save(ctx, key, out, true); err != nil {
		return fail(502)
	}
	return npmResponse(w, r, 201, []byte(`{"ok":true}`))
}
