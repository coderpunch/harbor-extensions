// SPDX-License-Identifier: Apache-2.0

// Package cppackages authorizes a fixed set of external repositories using
// Harbor's project ACLs. Package storage and caching belong to their managers.
package cppackages

import (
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
	Format   string `json:"format"`
	Project  string `json:"project"`
	ID       int64  `json:"project_id"`
	URL      string `json:"url"`
	Publish  bool   `json:"publish"`
	AuthFile string `json:"authorization_file"`

	base          *url.URL
	authorization string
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
		u, err := url.Parse(repo.URL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
			strings.ContainsAny(repo.URL, "?#%") || !strings.HasSuffix(u.Path, "/") ||
			!validPath(strings.TrimPrefix(u.Path, "/")) {
			return nil, errors.New("expected an HTTPS repository base ending with /")
		}
		repo.base = u
		if repo.AuthFile != "" {
			data, err := readFile(repo.AuthFile, 8192)
			if err != nil {
				return nil, err
			}
			repo.authorization = strings.TrimSuffix(string(data), "\n")
			if !authorization.MatchString(repo.authorization) {
				return nil, errors.New("expected one Basic or Bearer authorization header value")
			}
		}
		repos[key] = repo
	}
	return repos, nil
}
