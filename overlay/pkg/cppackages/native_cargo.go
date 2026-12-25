// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"
	"github.com/pelletier/go-toml/v2"
	strict "sigs.k8s.io/json"
)

const (
	cargoMaxMetadata = 1 << 20
	cargoMaxCrate    = 32 << 20
	cargoMaxUnpacked = 128 << 20
	cargoMaxIndex    = 4 << 20
)

var cargoName = regexp.MustCompile("^[A-Za-z][A-Za-z0-9_-]{0,63}$")

// Cargo's upload API and sparse index use different representations for
// version requirements and aliases. Keep the wire formats separate.
type cargoPublish struct {
	Name    string `json:"name"`
	Version string `json:"vers"`
	Deps    []struct {
		Name     string   `json:"name"`
		Alias    *string  `json:"explicit_name_in_toml"`
		Version  string   `json:"version_req"`
		Features []string `json:"features"`
		Optional bool     `json:"optional"`
		Default  *bool    `json:"default_features"`
		Target   *string  `json:"target"`
		Kind     string   `json:"kind"`
		Registry *string  `json:"registry"`
	} `json:"deps"`
	Features map[string][]string `json:"features"`
	Links    *string             `json:"links"`
	Rust     *string             `json:"rust_version"`
}

type cargoDependency struct {
	Name     string   `json:"name"`
	Package  string   `json:"package,omitempty"`
	Req      string   `json:"req"`
	Features []string `json:"features"`
	Optional bool     `json:"optional"`
	Default  bool     `json:"default_features"`
	Target   *string  `json:"target"`
	Kind     string   `json:"kind"`
	Registry *string  `json:"registry"`
}

type cargoEntry struct {
	Name      string              `json:"name"`
	Version   string              `json:"vers"`
	Deps      []cargoDependency   `json:"deps"`
	Checksum  string              `json:"cksum"`
	Features  map[string][]string `json:"features"`
	Features2 map[string][]string `json:"features2,omitempty"`
	Yanked    bool                `json:"yanked"`
	Links     *string             `json:"links"`
	Rust      *string             `json:"rust_version,omitempty"`
	Schema    int                 `json:"v"`
}

func cargoIndexPath(name string) string {
	if !cargoName.MatchString(name) {
		return ""
	}
	n := strings.ToLower(name)
	switch len(n) {
	case 1:
		return "1/" + n
	case 2:
		return "2/" + n
	case 3:
		return "3/" + n[:1] + "/" + n
	default:
		return n[:2] + "/" + n[2:4] + "/" + n
	}
}

func cargoMetadata(raw []byte) (cargoEntry, bool) {
	var p cargoPublish
	issues, err := strict.UnmarshalStrict(raw, &p, strict.DisallowDuplicateFields)
	if err != nil || len(issues) != 0 || !cargoName.MatchString(p.Name) || len(p.Version) > 128 {
		return cargoEntry{}, false
	}
	if _, err = semver.StrictNewVersion(p.Version); err != nil {
		return cargoEntry{}, false
	}
	e := cargoEntry{Name: p.Name, Version: p.Version, Schema: 2, Links: p.Links, Rust: p.Rust,
		Features: map[string][]string{}, Features2: map[string][]string{}, Deps: make([]cargoDependency, 0, len(p.Deps))}
	for _, d := range p.Deps {
		if !cargoName.MatchString(d.Name) || strings.TrimSpace(d.Version) == "" {
			return cargoEntry{}, false
		}
		// Never turn a publisher-supplied arbitrary URL into a registry that
		// readers are instructed to contact. A nil registry means this index.
		if d.Registry != nil && *d.Registry != "https://github.com/rust-lang/crates.io-index" && *d.Registry != "sparse+https://index.crates.io/" {
			return cargoEntry{}, false
		}
		if d.Kind == "" {
			d.Kind = "normal"
		}
		if d.Kind != "normal" && d.Kind != "dev" && d.Kind != "build" {
			return cargoEntry{}, false
		}
		if d.Features == nil {
			d.Features = []string{}
		}
		dep := cargoDependency{Name: d.Name, Req: d.Version, Features: d.Features, Optional: d.Optional, Default: d.Default == nil || *d.Default, Target: d.Target, Kind: d.Kind, Registry: d.Registry}
		if d.Alias != nil {
			if !cargoName.MatchString(*d.Alias) {
				return cargoEntry{}, false
			}
			dep.Name, dep.Package = *d.Alias, d.Name
		}
		e.Deps = append(e.Deps, dep)
	}
	for name, values := range p.Features {
		if values == nil || name == "" {
			return cargoEntry{}, false
		}
		dest := e.Features
		for _, value := range values {
			if strings.HasPrefix(value, "dep:") || strings.Contains(value, "?/") {
				dest = e.Features2
				break
			}
		}
		dest[name] = values
	}
	return e, true
}

// Validate the tar stream without ever extracting files on the Core host.
// Bound both decompression and the amount of TOML fed to the parser.
func cargoArchive(crate []byte, e cargoEntry) bool {
	input := bytes.NewReader(crate)
	gz, err := gzip.NewReader(input)
	if err != nil {
		return false
	}
	defer gz.Close()
	gz.Multistream(false)
	limited := &io.LimitedReader{R: gz, N: cargoMaxUnpacked + 1}
	archive := tar.NewReader(limited)
	root := e.Name + "-" + e.Version + "/"
	manifest := false
	seen := make(map[string]struct{})
	var expanded int64
	for i := 0; i < 16384; i++ {
		h, err := archive.Next()
		if err == io.EOF {
			// Force validation of the gzip trailer even after the tar end marker.
			_, err = io.Copy(io.Discard, limited)
			return manifest && err == nil && limited.N > 0 && input.Len() == 0
		}
		if err != nil || !strings.HasPrefix(h.Name, root) || strings.Contains(h.Name, "\\") {
			return false
		}
		name := strings.TrimSuffix(h.Name, "/")
		if path.Clean(name) != name {
			return false
		}
		if h.Typeflag == tar.TypeDir {
			continue
		}
		if h.Typeflag != tar.TypeReg || h.Name != name || h.Size < 0 || h.Size > cargoMaxUnpacked-expanded {
			return false
		}
		expanded += h.Size
		if _, duplicate := seen[name]; duplicate {
			return false
		}
		seen[name] = struct{}{}
		if name != root+"Cargo.toml" {
			continue
		}
		if manifest || h.Size > cargoMaxMetadata {
			return false
		}
		data, err := io.ReadAll(archive)
		if err != nil {
			return false
		}
		var doc struct {
			Package struct{ Name, Version string } `toml:"package"`
		}
		if toml.Unmarshal(data, &doc) != nil || doc.Package.Name != e.Name || doc.Package.Version != e.Version {
			return false
		}
		manifest = true
	}
	return false
}

func cargoFrame(r io.Reader, limit uint32) ([]byte, bool) {
	var size uint32
	if binary.Read(r, binary.LittleEndian, &size) != nil || size == 0 || size > limit {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(r, int64(size)))
	return data, err == nil && len(data) == int(size)
}

func cargoError(w http.ResponseWriter, status int, detail string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]string{{"detail": detail}}})
}

func cargoUpload(w http.ResponseWriter, r *http.Request, store packageStore) {
	// Cargo 1.75 sends the binary publish frame without a Content-Type.
	ct := r.Header.Get("Content-Type")
	media, _, err := mime.ParseMediaType(ct)
	if (ct != "" && (err != nil || media != "application/octet-stream")) || r.Header.Get("Content-Encoding") != "" {
		cargoError(w, 415, "expected unencoded Cargo publish data")
		return
	}
	if r.ContentLength > cargoMaxMetadata+cargoMaxCrate+8 {
		cargoError(w, 413, "crate too large")
		return
	}
	raw, ok := cargoFrame(r.Body, cargoMaxMetadata)
	e, valid := cargoMetadata(raw)
	if !ok || !valid {
		cargoError(w, 400, "invalid Cargo metadata")
		return
	}
	crate, ok := cargoFrame(r.Body, cargoMaxCrate)
	var extra [1]byte
	if !ok {
		cargoError(w, 400, "invalid crate size")
		return
	}
	if _, err := io.ReadFull(r.Body, extra[:]); err != io.EOF || !cargoArchive(crate, e) {
		cargoError(w, 400, "invalid crate archive")
		return
	}
	e.Checksum = fmt.Sprintf("%x", sha256.Sum256(crate))
	shard := cargoIndexPath(e.Name)
	key := ".meta/" + shard
	ctx := r.Context()
	index, err := store.Load(ctx, key, cargoMaxIndex)
	if errors.Is(err, errMissing) {
		// A pre-seeded read-only index must not disappear behind a new
		// managed index that omits its previously visible releases.
		_, seedErr := store.Load(ctx, shard, cargoMaxIndex)
		if seedErr == nil {
			cargoError(w, 409, "cannot publish over a seeded Cargo index")
			return
		}
		if !errors.Is(seedErr, errMissing) {
			cargoError(w, 502, "cannot check seeded Cargo index")
			return
		}
	} else if err != nil || len(index) == 0 || index[len(index)-1] != '\n' {
		cargoError(w, 502, "cannot load Cargo index")
		return
	}
	// Cargo treats build metadata as irrelevant for version uniqueness.
	version, _, _ := strings.Cut(e.Version, "+")
	for row := range bytes.Lines(index) {
		var old struct {
			Name    string `json:"name"`
			Version string `json:"vers"`
		}
		if json.Unmarshal(row, &old) != nil || old.Version == "" || old.Name == "" {
			cargoError(w, 502, "invalid existing Cargo index")
			return
		}
		prior, _, _ := strings.Cut(old.Version, "+")
		if old.Name != e.Name || prior == version {
			cargoError(w, 409, "crate name or version conflicts with existing release")
			return
		}
	}
	newRow, err := json.Marshal(e)
	if err != nil || len(index)+len(newRow)+1 > cargoMaxIndex {
		cargoError(w, 413, "Cargo index too large")
		return
	}
	download := "crates/" + e.Name + "/" + e.Version + "/download"
	if err = store.Save(ctx, download, crate, false); err != nil {
		// The native store treats identical bytes as a successful retry if a
		// prior publication failed between the payload and index commits.
		if errors.Is(err, errPackageReview) {
			cargoError(w, http.StatusForbidden, errPackageReview.Error())
		} else if errors.Is(err, errConflict) {
			cargoError(w, 409, "crate already exists")
		} else {
			cargoError(w, 502, "cannot store crate")
		}
		return
	}
	if err = store.Save(ctx, key, append(append(index, newRow...), '\n'), true); err != nil {
		cargoError(w, 502, "cannot update Cargo index")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"warnings":{"invalid_categories":[],"invalid_badges":[],"other":[]}}`)
}

// A yank edits the mutable sparse index only. As for publication, the
// gateway checks push access and serveNative holds the repository lease.
func parseCargoYank(suffix string) (name, version, method string) {
	rest, ok := strings.CutPrefix(suffix, "api/v1/crates/")
	if !ok {
		return "", "", ""
	}
	name, rest, _ = strings.Cut(rest, "/")
	version, action, _ := strings.Cut(rest, "/")
	if !cargoName.MatchString(name) || !cargoCacheVersion(version) {
		return "", "", ""
	}
	switch action {
	case "yank":
		return name, version, http.MethodDelete
	case "unyank":
		return name, version, http.MethodPut
	}
	return "", "", ""
}

func cargoYankMethod(suffix string) string {
	_, _, method := parseCargoYank(suffix)
	return method
}

func cargoYank(w http.ResponseWriter, r *http.Request, name, version string, store packageStore) {
	if r.ContentLength != 0 {
		cargoError(w, 400, "expected an empty Cargo yank request")
		return
	}
	ctx := r.Context()
	shard := cargoIndexPath(name)
	key := ".meta/" + shard
	index, err := store.Load(ctx, key, cargoMaxIndex)
	if errors.Is(err, errMissing) {
		cargoError(w, 404, "crate version not found")
		return
	}
	if err != nil || len(index) == 0 || index[len(index)-1] != '\n' {
		cargoError(w, 502, "cannot load Cargo index")
		return
	}

	// Preserve every other release byte for byte. Never turn an ambiguous
	// version or malformed index into a partial update.
	yank := r.Method == http.MethodDelete
	seen := make(map[string]bool)
	found := false
	var updated []byte
	var publishedName string
	end := 0
	for row := range bytes.Lines(index) {
		end += len(row)
		var e struct {
			Name     string `json:"name"`
			Version  string `json:"vers"`
			Yanked   *bool  `json:"yanked"`
			Checksum string `json:"cksum"`
		}
		problems, err := strict.UnmarshalStrict(row, &e, strict.DisallowDuplicateFields)
		release, _, _ := strings.Cut(e.Version, "+")
		if err != nil || len(problems) != 0 || e.Yanked == nil || cargoIndexPath(e.Name) != shard ||
			publishedName != "" && publishedName != e.Name || !cargoCacheVersion(e.Version) ||
			!ociDigest.MatchString("sha256:"+e.Checksum) || seen[release] {
			cargoError(w, 502, "invalid Cargo index")
			return
		}
		publishedName, seen[release] = e.Name, true
		if e.Version != version || e.Name != name {
			continue
		}
		found = true
		if *e.Yanked == yank {
			continue
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(row, &fields); err != nil {
			cargoError(w, 502, "invalid Cargo index")
			return
		}
		fields["yanked"] = json.RawMessage(strconv.FormatBool(yank))
		next, err := json.Marshal(fields)
		if err != nil || len(index)-len(row)+len(next)+1 > cargoMaxIndex {
			cargoError(w, 413, "Cargo index too large")
			return
		}
		updated = bytes.Join([][]byte{index[:end-len(row)], append(next, '\n'), index[end:]}, nil)
	}
	if !found {
		cargoError(w, 404, "crate version not found")
		return
	}
	if updated != nil {
		if err := store.Save(ctx, key, updated, true); err != nil {
			cargoError(w, 502, "cannot update Cargo index")
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func (repo repository) serveCargo(w http.ResponseWriter, r *http.Request, suffix, baseURL string, store packageStore) bool {
	if r.Method == "PUT" && suffix == "api/v1/crates/new" {
		cargoUpload(w, r, store)
		return true
	}
	if name, version, method := parseCargoYank(suffix); method != "" && r.Method == method {
		cargoYank(w, r, name, version, store)
		return true
	}
	if r.Method != "GET" && r.Method != "HEAD" {
		return false
	}
	if repo.serveCargoAPI(w, r, suffix, store, cargoNames) {
		return true
	}
	var data []byte
	if suffix == "config.json" {
		// baseURL is trusted operator configuration. Never derive credential
		// destinations from the request's Host or forwarding headers.
		data, _ = json.Marshal(map[string]any{"dl": baseURL + "crates", "api": strings.TrimSuffix(baseURL, "/"), "auth-required": true})
		w.Header().Set("Content-Type", "application/json")
	} else {
		if suffix == "" || suffix != cargoIndexPath(path.Base(suffix)) {
			return false
		}
		var err error
		data, err = store.Load(r.Context(), ".meta/"+suffix, cargoMaxIndex)
		if errors.Is(err, errMissing) {
			return false
		}
		if err != nil {
			cargoError(w, 502, "cannot load Cargo index")
			return true
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
	}
	if value := r.Header.Get("Range"); value != "" && !byteRange.MatchString(value) {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", len(data)))
		cargoError(w, 416, "single byte range required")
		return true
	}
	w.Header().Set("ETag", fmt.Sprintf(`"%x"`, sha256.Sum256(data)))
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(data))
	return true
}
