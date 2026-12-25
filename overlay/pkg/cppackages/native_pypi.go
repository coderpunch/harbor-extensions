// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/textproto"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	pypiMetadata   = ".meta/pypi/index"
	pypiIndexLimit = 4 << 20
	pypiFormLimit  = 64 << 20
	pypiMedia      = "application/vnd.pypi.simple.v1+json"
)

var (
	pypiName       = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9._-]{0,198}[a-zA-Z0-9])?$`)
	pypiSeparators = regexp.MustCompile(`[-_.]+`)
	pypiVersion    = regexp.MustCompile(`^[0-9][0-9a-zA-Z._!+]{0,127}$`)
	pypiWheelTag   = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.]*$`)
)

func pypiNormalized(name string) string {
	return strings.ToLower(pypiSeparators.ReplaceAllString(name, "-"))
}

type pypiRecord struct {
	SHA256         string `json:"sha256"`
	RequiresPython string `json:"requires_python,omitempty"`
}

// One bounded snapshot keeps the project listing and per-project file lists
// consistent. URLs are constructed on read and never trusted from storage.
type pypiIndex map[string]map[string]pypiRecord

func pypiLoad(ctx context.Context, store packageStore) (pypiIndex, error) {
	raw, err := store.Load(ctx, pypiMetadata, pypiIndexLimit)
	if errors.Is(err, errMissing) {
		return pypiIndex{}, nil
	}
	var index pypiIndex
	if err != nil || len(raw) > pypiIndexLimit || json.Unmarshal(raw, &index) != nil || index == nil {
		return nil, errors.New("invalid PyPI metadata")
	}
	return index, nil
}

func pypiValidFile(name, version, filename, kind, python string) bool {
	if !pypiName.MatchString(name) || !pypiVersion.MatchString(version) || len(filename) > 255 || !segment.MatchString(filename) {
		return false
	}
	switch kind {
	case "sdist":
		stem, ok := strings.CutSuffix(filename, ".tar.gz")
		if !ok {
			stem, ok = strings.CutSuffix(filename, ".zip")
		}
		dist, match := strings.CutSuffix(stem, "-"+version)
		return ok && match && python == "source" && pypiNormalized(dist) == pypiNormalized(name)
	case "bdist_wheel":
		stem, ok := strings.CutSuffix(filename, ".whl")
		parts := strings.Split(stem, "-")
		if !ok || (len(parts) != 5 && len(parts) != 6) || pypiNormalized(parts[0]) != pypiNormalized(name) || parts[1] != version || parts[len(parts)-3] != python {
			return false
		}
		for _, field := range parts[2:] {
			if !pypiWheelTag.MatchString(field) {
				return false
			}
		}
		return true
	}
	return false
}

type pypiUpload struct {
	name, filename string
	data           []byte
	record         pypiRecord
}

// Read one legacy upload. Check the original Content-Disposition filename
// before any path stripping. Bound both file data and optional metadata.
func pypiRead(r *http.Request) (*pypiUpload, bool) {
	typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || typ != "multipart/form-data" {
		return nil, false
	}
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, false
	}
	fields := make(map[string]string)
	u := &pypiUpload{}
	remaining := int64(2 << 20)
	for count := 0; ; count++ {
		part, err := mr.NextRawPart()
		if err == io.EOF {
			break
		}
		if err != nil || count >= 512 || part.Header.Get("Content-Transfer-Encoding") != "" {
			return nil, false
		}
		typ, params, err := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
		key := params["name"]
		if err != nil || typ != "form-data" || key == "" {
			return nil, false
		}
		if key == "content" {
			if u.filename != "" || params["filename"] == "" {
				return nil, false
			}
			u.filename = params["filename"]
			u.data, err = io.ReadAll(io.LimitReader(part, pypiFormLimit+1))
			if err != nil || len(u.data) == 0 || len(u.data) > pypiFormLimit {
				return nil, false
			}
			continue
		}
		if params["filename"] != "" || key == "attestations" {
			return nil, false
		}
		field, err := io.ReadAll(io.LimitReader(part, remaining+1))
		remaining -= int64(len(field))
		if err != nil || remaining < 0 {
			return nil, false
		}
		switch key {
		case ":action", "protocol_version", "name", "version", "sha256_digest", "requires_python", "filetype", "pyversion":
			if _, dup := fields[key]; dup {
				return nil, false
			}
			fields[key] = string(field)
		}
	}
	if fields[":action"] != "file_upload" || fields["protocol_version"] != "1" ||
		!pypiValidFile(fields["name"], fields["version"], u.filename, fields["filetype"], fields["pyversion"]) || len(fields["requires_python"]) > 512 {
		return nil, false
	}
	sha := sha256.Sum256(u.data)
	digest := hex.EncodeToString(sha[:])
	if !strings.EqualFold(fields["sha256_digest"], digest) {
		return nil, false
	}
	u.name = pypiNormalized(fields["name"])
	requires, ok := pypiArchive(u, fields["version"])
	if !ok || fields["requires_python"] != "" && fields["requires_python"] != requires {
		return nil, false
	}
	u.record = pypiRecord{SHA256: digest, RequiresPython: requires}
	return u, true
}

// Validate the identity in the archive without extracting any paths. Bound
// both decompression and the amount of core metadata considered.
func pypiArchive(u *pypiUpload, version string) (string, bool) {
	const limit = 256 << 20
	var metadata []byte
	var sourceRoot string
	seen := map[string]bool{}
	visit := func(filename string, body io.Reader) bool {
		filename = strings.TrimSuffix(filename, "/")
		if len(filename) > 1024 || filename == "." || !fs.ValidPath(filename) || strings.ContainsAny(filename, ":\\") || seen[filename] || len(seen) >= 16384 {
			return false
		}
		seen[filename] = true
		root, leaf, ok := strings.Cut(filename, "/")
		if !strings.HasSuffix(u.filename, ".whl") {
			if sourceRoot == "" {
				sourceRoot = root
			}
			if root != sourceRoot {
				return false
			}
		}
		if !ok {
			return true
		}
		if strings.HasSuffix(u.filename, ".whl") {
			if !strings.HasSuffix(root, ".dist-info") || leaf != "METADATA" {
				return true
			}
		} else if leaf != "PKG-INFO" {
			return true
		}
		if metadata != nil {
			return false
		}
		var err error
		metadata, err = io.ReadAll(io.LimitReader(body, 2<<20+1))
		return err == nil && len(metadata) <= 2<<20
	}
	stream := bytes.NewReader(u.data)
	if strings.HasSuffix(u.filename, ".tar.gz") {
		gz, err := gzip.NewReader(stream)
		if err != nil {
			return "", false
		}
		defer gz.Close()
		gz.Multistream(false)
		bounded := &io.LimitedReader{R: gz, N: limit + 1}
		tr := tar.NewReader(bounded)
		for {
			part, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil || part.Typeflag != tar.TypeReg && part.Typeflag != tar.TypeDir || !visit(part.Name, tr) {
				return "", false
			}
		}
		if _, err = io.Copy(io.Discard, bounded); err != nil || bounded.N <= 0 || stream.Len() != 0 {
			return "", false
		}
	} else {
		zr, err := zip.NewReader(stream, stream.Size())
		if err != nil || len(zr.File) > 16384 {
			return "", false
		}
		remaining := uint64(limit)
		for _, member := range zr.File {
			if member.UncompressedSize64 > remaining || !member.Mode().IsRegular() && !member.Mode().IsDir() {
				return "", false
			}
			remaining -= member.UncompressedSize64
			file, err := member.Open()
			if err != nil {
				return "", false
			}
			ok := visit(member.Name, file)
			if ok {
				_, err = io.Copy(io.Discard, file)
			}
			file.Close()
			if !ok || err != nil {
				return "", false
			}
		}
	}
	if len(metadata) == 0 {
		return "", false
	}
	header, err := textproto.NewReader(bufio.NewReader(bytes.NewReader(append(metadata, '\n', '\n')))).ReadMIMEHeader()
	if err != nil || header.Get("Metadata-Version") == "" || len(header.Values("Requires-Python")) > 1 || len(header.Values("Name")) != 1 || len(header.Values("Version")) != 1 ||
		pypiNormalized(header.Get("Name")) != u.name || header.Get("Version") != version || len(header.Get("Requires-Python")) > 512 {
		return "", false
	}
	return header.Get("Requires-Python"), true
}

func pypiFilePath(name, filename string) string { return "packages/" + name + "/" + filename }

func pypiPublish(w http.ResponseWriter, r *http.Request, store packageStore) {
	if r.ContentLength > pypiFormLimit {
		http.Error(w, "PyPI upload too large", 413)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, pypiFormLimit)
	u, ok := pypiRead(r)
	if !ok {
		http.Error(w, "invalid PyPI upload or checksum", 400)
		return
	}
	ctx := r.Context()
	index, err := pypiLoad(ctx, store)
	if err != nil {
		http.Error(w, "index unavailable", 502)
		return
	}
	if index[u.name] == nil {
		index[u.name] = make(map[string]pypiRecord)
	}
	if _, dup := index[u.name][u.filename]; dup {
		http.Error(w, "file already published", 409)
		return
	}
	index[u.name][u.filename] = u.record
	metadata, err := json.Marshal(index)
	if err != nil || len(metadata) > pypiIndexLimit {
		http.Error(w, "PyPI index full", 507)
		return
	}
	key := pypiFilePath(u.name, u.filename)
	err = store.Save(ctx, key, u.data, false)
	if errors.Is(err, errPackageReview) {
		http.Error(w, errPackageReview.Error(), http.StatusForbidden)
		return
	} else if errors.Is(err, errConflict) {
		http.Error(w, "file already exists", 409)
		return
	} else if err != nil {
		http.Error(w, "publication failed", 502)
		return
	}
	if err = store.Save(ctx, pypiMetadata, metadata, true); err != nil {
		http.Error(w, "index update failed", 502)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// The Simple API v1 subset shared by hosted and cached indexes. Only
// advertise metadata sidecars tied to a known SHA-256 digest.
type pypiProject struct {
	Meta struct {
		APIVersion string `json:"api-version"`
	} `json:"meta"`
	Name  string     `json:"name"`
	Files []pypiFile `json:"files"`
}

type pypiFile struct {
	Metadata       pypiSidecar       `json:"core-metadata,omitempty"`
	LegacyMetadata pypiSidecar       `json:"dist-info-metadata,omitempty"`
	Filename       string            `json:"filename"`
	URL            string            `json:"url"`
	Hashes         map[string]string `json:"hashes"`
	RequiresPython string            `json:"requires-python,omitempty"`
	Yanked         any               `json:"yanked,omitempty"`
}

func servePyPI(w http.ResponseWriter, r *http.Request, path, baseURL string, store packageStore) bool {
	if r.Method == "POST" && (path == "" || path == "legacy/") {
		pypiPublish(w, r, store)
		return true
	}
	if r.Method != "GET" && r.Method != "HEAD" {
		return false
	}
	suffix, ok := strings.CutPrefix(path, "simple/")
	if !ok {
		return false
	}
	name := strings.TrimSuffix(suffix, "/")
	if name != "" && !pypiName.MatchString(name) {
		return false
	}
	media := pypiIndexMedia(w, r)
	if media == "" {
		return true
	}
	name = pypiNormalized(name)
	index, err := pypiLoad(r.Context(), store)
	if err != nil {
		http.Error(w, "index unavailable", 502)
		return true
	}
	if len(index) == 0 || name != "" && len(index[name]) == 0 {
		return false
	}
	var data []byte
	if name == "" {
		names := make([]string, 0, len(index))
		for n := range index {
			if !pypiName.MatchString(n) || n != pypiNormalized(n) {
				http.Error(w, "invalid index", 502)
				return true
			}
			names = append(names, n)
		}
		sort.Strings(names)
		data, err = renderPyPIRoot(names, baseURL, media)
	} else {
		files := make([]pypiFile, 0, len(index[name]))
		for filename, record := range index[name] {
			if len(record.SHA256) != 64 || len(record.RequiresPython) > 512 || len(filename) > 255 || !segment.MatchString(filename) {
				http.Error(w, "invalid index", 502)
				return true
			}
			if _, err := hex.DecodeString(record.SHA256); err != nil {
				http.Error(w, "invalid index", 502)
				return true
			}
			files = append(files, pypiFile{Filename: filename, URL: baseURL + pypiFilePath(name, filename), Hashes: map[string]string{"sha256": record.SHA256}, RequiresPython: record.RequiresPython})
		}
		sort.Slice(files, func(i, j int) bool { return files[i].Filename < files[j].Filename })
		pkg := pypiProject{Name: name, Files: files}
		pkg.Meta.APIVersion = "1.0"
		data, err = pkg.render(media)
	}
	if err != nil {
		http.Error(w, "invalid index", 502)
		return true
	}
	w.Header().Set("Content-Type", media)
	w.Header().Set("Content-Disposition", "attachment")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(200)
	if r.Method != "HEAD" {
		_, _ = w.Write(data)
	}
	return true
}
