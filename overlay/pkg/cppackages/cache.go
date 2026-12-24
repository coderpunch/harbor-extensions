// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"errors"
	"net/url"
	"os"
	"strings"
)

// Paths are decoded, relative to the configured repository or assets base.
// A linked payload gets its location and integrity from the index only.
type cacheRoute struct {
	digest   string                           // required content digest for a directly addressed object
	path     string                           // optional canonical upstream path, defaults to requested path
	parent   string                           // local index path for linked payload
	accept   string                           // optional trusted upstream Accept
	media    string                           // trusted local Content-Type
	index    func([]byte) (cacheIndex, error) // refreshable metadata
	validate func(*os.File, int64) error
	local    []byte // locally generated content only
}

type cacheIndex struct {
	data  []byte               // client-facing metadata
	files map[string]cacheFile // keyed by decoded local path
}

type cacheFile struct {
	path   string // decoded upstream path relative to assets base
	size   int64
	digest string // "sha256:<lowercase hex>" or "sha512:<lowercase hex>"
}

type upstream struct {
	SumDB         *checksumDB `json:"sumdb,omitempty"`
	URL           string      `json:"url"`
	AssetsURL     string      `json:"assets_url"`
	AuthFile      string      `json:"authorization_file"`
	Refresh       int         `json:"refresh_seconds"`
	base, assets  *url.URL
	authorization string
}

func (repo repository) root() string {
	if repo.linkedRoot != "" {
		return repo.linkedRoot
	}
	return strings.TrimSuffix(repo.URL, "/") + prefix + repo.Format + "/" + repo.Project + "/"
}

func (repo repository) configureCache() error {
	u := repo.Upstream
	if repo.Storage != "harbor" || repo.Publish || repo.Seed {
		return errors.New("upstream requires read-only Harbor storage")
	}
	if u.Refresh != 0 && u.Refresh < 60 || u.Refresh > 86400 {
		return errors.New("invalid refresh interval")
	}
	if u.Refresh == 0 {
		u.Refresh = 300
	}
	var err error
	u.base, err = repositoryBase(u.URL)
	if err != nil {
		return err
	}
	if u.SumDB != nil {
		if repo.Format != "go" {
			return errors.New("sumdb requires a Go module cache")
		}
		if err := u.SumDB.configure(); err != nil {
			return err
		}
	}
	u.assets = u.base
	if u.AssetsURL != "" {
		switch repo.Format {
		case "npm", "pypi", "cargo", "nix":
		default:
			return errors.New("unsupported separate asset root")
		}
		u.assets, err = repositoryBase(u.AssetsURL)
		if err != nil {
			return err
		}
	}
	u.authorization, err = readAuthorization(u.AuthFile)
	if err != nil {
		return err
	}
	if u.authorization != "" && (u.authorization == repo.authorization || basicValue(u.authorization) != "" && basicValue(u.authorization) == basicValue(repo.authorization)) {
		return errors.New("use separate upstream credentials")
	}
	return nil
}

// Never pass a remote URL to the transport. Resolve a link against the index
// and retain only a decoded path under the exact configured asset prefix.
func (repo repository) assetPath(rawURL, indexPath string) (string, error) {
	ref, err := url.Parse(rawURL)
	if err != nil || rawURL == "" || len(rawURL) > 4096 || strings.ContainsAny(rawURL, "?#") ||
		ref.User != nil || ref.Opaque != "" || !validPath(strings.TrimPrefix(ref.Path, "/")) ||
		strings.HasPrefix(rawURL, "//") || strings.Contains(strings.ToLower(rawURL), "%2f") {
		return "", errIntegrity
	}
	index := *repo.Upstream.base
	index.Path += indexPath
	resolved := index.ResolveReference(ref)
	root := repo.Upstream.assets
	path, ok := strings.CutPrefix(resolved.Path, root.Path)
	if !ok || resolved.Scheme != root.Scheme || resolved.Host != root.Host ||
		path == "" || strings.HasSuffix(path, "/") || !validPath(path) {
		return "", errIntegrity
	}
	return path, nil
}
