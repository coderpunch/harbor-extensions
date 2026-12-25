// SPDX-License-Identifier: Apache-2.0

// Package cppackages serves Harbor OCI-backed and external package repositories
// using the same Harbor project permission checks.
package cppackages

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	strict "sigs.k8s.io/json"
)

type repository struct {
	Upstream    *upstream `json:"upstream"`
	Storage     string    `json:"storage"`
	Seed        bool      `json:"seed"`
	robotName   string
	linkedRoot  string // Request-local public URL, never a backend or credential source.
	Format      string `json:"format"`
	Project     string `json:"project"`
	ID          int64  `json:"project_id"`
	URL         string `json:"url"`
	Publish     bool   `json:"publish"`
	AllowDelete bool   `json:"allow_delete"`
	LinkedRead  bool   `json:"linked_read"`
	AuthFile    string `json:"authorization_file"`
	// Keep a missing policy distinct from a malformed or null one.
	Review json.RawMessage `json:"review,omitempty"`

	base          *url.URL
	authorization string
	review        *reviewPolicy
}

type repositories map[string]repository

var configured repositories

func init() {
	path, ok := os.LookupEnv("HARBOR_PACKAGE_REPOSITORIES_CONFIG")
	if !ok {
		return
	}
	cfg, err := load(path)
	if err != nil {
		log.Fatal("invalid package repository config: ", err)
	}
	configured = cfg
}

func readFile(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("absolute file path required")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open file")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("unreadable or oversized file")
	}
	return data, nil
}

var (
	projectName   = regexp.MustCompile("^[a-z0-9][a-z0-9._-]{0,254}$")
	authorization = regexp.MustCompile("^(?i:Basic|Bearer) [A-Za-z0-9._~+/-]+=*$")
)

// Empty method means a read-only protocol, even for Harbor administrators.
var publishMethod = map[string]string{
	"npm": "PUT", "pypi": "POST", "maven": "PUT", "cargo": "PUT",
	"nix": "PUT", "go": "", "homebrew": "",
}

func load(path string) (repositories, error) {
	data, err := readFile(path, 1<<20)
	if err != nil {
		return nil, err
	}
	var cfg struct {
		Repositories []repository `json:"repositories"`
	}
	if problems, err := strict.UnmarshalStrict(data, &cfg); err != nil || len(problems) > 0 || len(cfg.Repositories) == 0 {
		return nil, errors.New("expected nonempty strict JSON repositories")
	}
	repos := make(repositories)
	for _, repo := range cfg.Repositories {
		key := repo.Format + "/" + repo.Project
		_, duplicate := repos[key]
		method, known := publishMethod[repo.Format]
		if duplicate || !known || repo.Publish && method == "" || repo.ID <= 0 || !projectName.MatchString(repo.Project) {
			return nil, errors.New("invalid or duplicate repository")
		}
		if repo.LinkedRead && (repo.Storage != "harbor" || repo.Upstream != nil ||
			repo.Format != "npm" && repo.Format != "cargo" && repo.Format != "maven") {
			return nil, errors.New("linked_read requires a hosted npm, Maven or Cargo repository")
		}
		if repo.AllowDelete && (repo.Format != "npm" || !repo.Publish || repo.Storage != "harbor" || repo.Upstream != nil) {
			return nil, errors.New("allow_delete requires a writable, hosted npm repository")
		}
		var err error
		repo.base, err = repositoryBase(repo.URL)
		if err != nil {
			return nil, err
		}
		repo.authorization, err = readAuthorization(repo.AuthFile)
		if err != nil {
			return nil, err
		}
		if repo.Upstream != nil {
			if err := repo.configureCache(); err != nil {
				return nil, err
			}
		}
		switch repo.Storage {
		case "", "external":
			if repo.Seed {
				return nil, errors.New("seeding requires Harbor storage")
			}
		case "harbor":
			if repo.Seed && repo.Format != "go" && repo.Format != "homebrew" && repo.Format != "nix" {
				return nil, errors.New("seeding is available only for Go, Homebrew and Nix trees")
			}
			user, pass, ok := strings.Cut(basicValue(repo.authorization), ":")
			if !ok || pass == "" || repo.base.Path != "/" || !strings.Contains(user, repo.Project+"+") ||
				!validPath(repo.Project) || len(repo.Project) > 200 {
				return nil, errors.New("Harbor storage requires an HTTPS Core origin and a project robot Basic credential")
			}
			repo.robotName = user
		default:
			return nil, errors.New("unknown repository storage")
		}
		if err := repo.configureReview(); err != nil {
			return nil, err
		}
		repos[key] = repo
	}
	return repos, nil
}

// Check the live configured robot prefix separately on each request.
func basicValue(header string) string {
	scheme, value, _ := strings.Cut(header, " ")
	if !strings.EqualFold(scheme, "Basic") {
		return ""
	}
	b, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || strings.ContainsAny(string(b), "\r\n\x00") {
		return ""
	}
	return string(b)
}

func repositoryBase(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		strings.ContainsAny(raw, "?#%") || !strings.HasSuffix(u.Path, "/") ||
		!validPath(strings.TrimPrefix(u.Path, "/")) {
		return nil, errors.New("expected an HTTPS repository base ending with /")
	}
	return u, nil
}

func readAuthorization(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	data, err := readFile(path, 8192)
	if err != nil {
		return "", err
	}
	value := strings.TrimSuffix(string(data), "\n")
	if !authorization.MatchString(value) {
		return "", errors.New("expected one Basic or Bearer authorization header value")
	}
	return value, nil
}
