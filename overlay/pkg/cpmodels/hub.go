// SPDX-License-Identifier: Apache-2.0

package cpmodels

import (
	"context"
	"crypto/sha1" // Git blob IDs from the Hub API.
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"sort"
	"strings"

	model "github.com/modelpack/model-spec/specs-go/v1"
)

const hub = "https://huggingface.co/"

type file struct {
	Name string `json:"rfilename"`
	Size *int64 `json:"size"`
	Git  string `json:"blobId"`
	LFS  *struct {
		Size *int64 `json:"size"`
		SHA  string `json:"sha256"`
	} `json:"lfs"`
}

type metadata struct {
	ID   string `json:"id"`
	SHA  string `json:"sha"`
	Card struct {
		License json.RawMessage `json:"license"`
	} `json:"cardData"`
	Files []file `json:"siblings"`
}

type importer struct {
	profile
	client *http.Client
	token  string
	root   string
}

func hubRedirect(req *http.Request, via []*http.Request) error {
	u := req.URL
	host := u.Hostname()
	if len(via) > 8 || u.Scheme != "https" || u.User != nil || (u.Port() != "" && u.Port() != "443") ||
		(host != "huggingface.co" && !strings.HasSuffix(host, ".huggingface.co") && !strings.HasSuffix(host, ".hf.co")) {
		return errors.New("refusing unexpected Hub redirect")
	}
	// The Go client can retain Authorization for subdomains. CDN URLs have
	// their own signatures and never need the repository credential.
	req.Header.Del("Referer") // The previous URL can carry a signed query string.
	if u.Host != "huggingface.co" {
		req.Header.Del("Authorization")
	}
	return nil
}

func (s *importer) get(ctx context.Context, suffix string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, hub+suffix, nil)
	if err != nil {
		return nil, errors.New("invalid model request")
	}
	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	res, err := s.client.Do(req)
	if err != nil {
		return nil, errors.New("Hub request failed")
	}
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		return nil, fmt.Errorf("Hub returned HTTP %d", res.StatusCode)
	}
	return res.Body, nil
}

func media(filename string) string {
	switch strings.ToLower(path.Base(filename)) {
	case "readme", "readme.txt", "license", "license.txt", "notice", "notice.txt":
		return model.MediaTypeModelDocRaw
	}
	switch path.Ext(filename) {
	case ".md":
		return model.MediaTypeModelDocRaw
	case ".safetensors", ".onnx", ".gguf":
		return model.MediaTypeModelWeightRaw
	case ".json", ".txt", ".model", ".tiktoken", ".jinja", ".yaml", ".yml":
		return model.MediaTypeModelWeightConfigRaw
	}
	return ""
}

func matches(patterns []string, filename string) bool {
	// Mirror the CLI's full-path globs, where * can span directories.
	name := strings.ReplaceAll(filename, "/", "\x01")
	for _, pattern := range patterns {
		if ok, _ := path.Match(strings.ReplaceAll(pattern, "/", "\x01"), name); ok {
			return true
		}
	}
	return false
}

func (s *importer) plan(ctx context.Context) ([]file, []string, error) {
	body, err := s.get(ctx, "api/models/"+s.Model+"/revision/"+s.Revision+"?blobs=true")
	if err != nil {
		return nil, nil, err
	}
	defer body.Close()
	const maxMetadata = 16 << 20
	data, err := io.ReadAll(io.LimitReader(body, maxMetadata+1))
	var m metadata
	if err != nil || len(data) > maxMetadata || json.Unmarshal(data, &m) != nil || m.ID != s.Model ||
		m.SHA != s.Revision || len(m.Files) > 16384 {
		return nil, nil, errors.New("invalid Hub metadata or unexpected model revision")
	}
	var licenses []string
	var one string
	if json.Unmarshal(m.Card.License, &one) == nil {
		licenses = []string{one}
	} else if json.Unmarshal(m.Card.License, &licenses) != nil {
		return nil, nil, errors.New("invalid model license")
	}
	if len(licenses) == 0 || len(licenses) > 64 {
		return nil, nil, errors.New("missing or invalid model license")
	}
	for _, id := range licenses {
		if !slices.Contains(s.Licenses, id) {
			return nil, nil, errors.New("unapproved model license")
		}
	}
	seen := map[string]bool{}
	var selected []file
	var weight bool
	left := s.MaxBytes
	for _, f := range m.Files {
		if len(f.Name) > 512 {
			return nil, nil, errors.New("model path exceeds 512 bytes")
		}
		if !matches(s.Include, f.Name) || matches(s.Exclude, f.Name) {
			continue
		}
		if seen[f.Name] || media(f.Name) == "" {
			return nil, nil, errors.New("duplicate or unsupported model file")
		}
		for _, part := range strings.Split(f.Name, "/") {
			if !filenamePart.MatchString(part) {
				return nil, nil, errors.New("unsafe model file path")
			}
		}
		if f.Size == nil || *f.Size < 0 || *f.Size > left || len(selected) >= 4096 {
			return nil, nil, errors.New("invalid or excessive model size")
		}
		if f.LFS != nil {
			if f.LFS.Size == nil || *f.LFS.Size != *f.Size || !digestPattern.MatchString(f.LFS.SHA) {
				return nil, nil, errors.New("invalid LFS descriptor")
			}
		} else if !commitPattern.MatchString(f.Git) {
			return nil, nil, errors.New("invalid Git blob ID")
		}
		seen[f.Name] = true
		weight = weight || media(f.Name) == model.MediaTypeModelWeightRaw
		left -= *f.Size
		selected = append(selected, f)
	}
	if !weight {
		return nil, nil, errors.New("selection needs a safetensors, GGUF or ONNX weight file")
	}
	for name := range seen {
		for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
			if seen[dir] {
				return nil, nil, errors.New("conflicting file and directory")
			}
		}
	}
	sort.Slice(selected, func(i, j int) bool { return selected[i].Name < selected[j].Name })
	return selected, licenses, nil
}

func (s *importer) download(ctx context.Context, f file) (string, error) {
	u := url.URL{Path: s.Model + "/resolve/" + s.Revision + "/" + f.Name}
	body, err := s.get(ctx, u.EscapedPath())
	if err != nil {
		return "", err
	}
	defer body.Close()
	pending := path.Join(s.root, "partial")
	out, err := os.OpenFile(pending, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", errors.New("cannot create model staging file")
	}
	sum := sha256.New()
	writer := io.MultiWriter(out, sum)
	var git hash.Hash
	if f.LFS == nil {
		git = sha1.New()
		fmt.Fprintf(git, "blob %d\x00", *f.Size)
		writer = io.MultiWriter(out, sum, git)
	}
	n, err := io.Copy(writer, io.LimitReader(body, *f.Size+1))
	closeErr := out.Close()
	if err != nil || closeErr != nil || n != *f.Size {
		return "", errors.New("model download failed or file size mismatch")
	}
	digest := hex.EncodeToString(sum.Sum(nil))
	if f.LFS != nil && digest != f.LFS.SHA {
		return "", errors.New("LFS content digest mismatch")
	}
	if git != nil && hex.EncodeToString(git.Sum(nil)) != f.Git {
		return "", errors.New("Git blob ID mismatch")
	}
	if os.Rename(pending, path.Join(s.root, "blobs/sha256", digest)) != nil {
		return "", errors.New("cannot stage verified model file")
	}
	return digest, nil
}
