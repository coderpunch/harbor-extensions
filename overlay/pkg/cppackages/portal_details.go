// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/mod/module"
)

const portalVersionLimit = 4096

// Only non-yanked files count. The Portal can't infer a client's Python,
// ABI or OS from a browser session, so distinguish unrestricted Python 3
// wheels from those that need a compatibility check.
type portalPyPI struct {
	Source     bool `json:"source"`
	Wheel      bool `json:"wheel"`
	GenericPy3 bool `json:"generic_py3"`
}

var (
	errPortalSelector = errors.New("invalid package selector")
	portalMavenName   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]*(\.[A-Za-z0-9_][A-Za-z0-9_-]*)*:[A-Za-z0-9_][A-Za-z0-9._-]*$`)
	portalTreeVersion = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+~-]{0,127}$`)
)

// For hosted packages, path is the public resource and hosted is its local
// index key. Cache views never fetch, revalidate or repopulate anything.
// Reuse the cache's scoped keys, withdrawal marker and metadata validators.
func (repo repository) portalIndex(ctx context.Context, store nativeStore, path, hosted string, limit int64) ([]byte, error) {
	if repo.Upstream == nil {
		return store.Load(ctx, hosted, limit)
	}
	route, ok := repo.cacheRoute(path)
	if !ok || route.index == nil {
		return nil, errPortalSelector
	}
	raw, err := repo.portalCachedIndex(ctx, store, route.path, limit)
	if err != nil {
		return nil, err
	}
	idx, err := route.index(raw)
	if err != nil {
		return nil, err
	}
	return idx.data, nil
}

// The caller validates the protocol-specific data before using it.
func (repo repository) portalCachedIndex(ctx context.Context, store nativeStore, path string, limit int64) ([]byte, error) {
	c := packageCache{repo: repo, store: store}
	raw, age, err := c.previous(ctx, repo.indexCacheKey(path))
	if err != nil {
		return nil, err
	}
	if raw == nil || age >= time.Duration(repo.refreshSeconds(ctx))*time.Second {
		return nil, errMissing
	}
	if int64(len(raw)) > limit {
		return nil, errIntegrity
	}
	return raw, nil
}

func (repo repository) loadPortalPackage(ctx context.Context, store nativeStore, pkg *portalPackage, version string) error {
	versions := map[string]bool{}
	var python portalPyPICatalog
	name := pkg.Name
	switch repo.Format {
	case "nix":
		key := name + ".narinfo"
		var raw []byte
		var err error
		if repo.Upstream == nil {
			raw, err = store.Load(ctx, treeKey("nix", key), 1<<20)
		} else {
			// Read the stored narinfo before the cache rewrites its URL.
			raw, err = repo.portalCachedIndex(ctx, store, key, 1<<20)
		}
		if err != nil {
			return err
		}
		record, err := parseNixRecord(name, raw)
		if err != nil || len(record.storePath) > 4096 {
			return errIntegrity
		}
		pkg.Nix = &portalNix{StorePath: record.storePath, NarHash: record.narHash, NarSize: record.narSize}
		pkg.Versions = []portalVersion{}
		return nil
	case "cargo":
		return repo.portalCargo(ctx, store, pkg, version)
	case "npm":
		if !npmValidName(name) {
			return errPortalSelector
		}
		raw, err := repo.portalIndex(ctx, store, name, ".meta/npm/"+name+".json", cacheIndexLimit)
		if err != nil {
			return err
		}
		var index npmIndex
		if json.Unmarshal(raw, &index) != nil || index.Name != name || index.Versions == nil {
			return errIntegrity
		}
		for v, m := range index.Versions {
			if m.Name != name || m.Version != v || !npmValidVersion(v) {
				return errIntegrity
			}
			versions[v] = true
		}
		pkg.Version = index.Tags["latest"]
	case "pypi":
		if !pypiName.MatchString(name) {
			return errPortalSelector
		}
		name = pypiNormalized(name)
		pkg.Name = name
		var err error
		python, err = repo.portalPythonFiles(ctx, store, name)
		if err != nil {
			return err
		}
		for v, files := range python {
			versions[v] = files.Source || files.Wheel
		}
	case "go":
		path, err := module.EscapePath(name)
		if err != nil {
			return errPortalSelector
		}
		path += "/@v/list"
		if _, ok := goTree(path); !ok || !validPath(path) {
			return errPortalSelector
		}
		raw, err := repo.portalIndex(ctx, store, path, treeKey("go", path), cacheIndexLimit)
		if err != nil {
			return err
		}
		for line := range bytes.Lines(raw) {
			v := string(bytes.TrimSpace(line))
			if v == "" {
				continue
			}
			if !goProxyVersion(v) {
				return errIntegrity
			}
			versions[v] = true
			if len(versions) > portalVersionLimit {
				return errIntegrity
			}
		}
	case "maven":
		if !portalMavenName.MatchString(name) {
			return errPortalSelector
		}
		group, artifact, _ := strings.Cut(name, ":")
		path := strings.ReplaceAll(group, ".", "/") + "/" + artifact + "/maven-metadata.xml"
		if !validPath(path) {
			return errPortalSelector
		}
		raw, err := repo.portalIndex(ctx, store, path, treeKey("maven", path), cacheIndexLimit)
		if err != nil {
			return err
		}
		var metadata struct {
			XMLName  xml.Name `xml:"metadata"`
			Group    string   `xml:"groupId"`
			Artifact string   `xml:"artifactId"`
			Release  string   `xml:"versioning>release"`
			Latest   string   `xml:"versioning>latest"`
			Versions []string `xml:"versioning>versions>version"`
		}
		if xml.Unmarshal(raw, &metadata) != nil || metadata.Group != group || metadata.Artifact != artifact {
			return errIntegrity
		}
		for _, v := range metadata.Versions {
			if !portalTreeVersion.MatchString(v) {
				return errIntegrity
			}
			versions[v] = true
		}
		pkg.Version = metadata.Release
		if pkg.Version == "" {
			pkg.Version = metadata.Latest
		}
	case "homebrew":
		path := "formula/" + name + ".json"
		if !brewMetadata.MatchString(path) || !validPath(name) {
			return errPortalSelector
		}
		raw, err := repo.portalIndex(ctx, store, path, treeKey("homebrew", path), cacheIndexLimit)
		if errors.Is(err, errMissing) {
			path = "api/" + path
			raw, err = repo.portalIndex(ctx, store, path, treeKey("homebrew", path), cacheIndexLimit)
		}
		if err != nil {
			return err
		}
		var formula struct {
			Name     string `json:"name"`
			Versions struct {
				Stable string `json:"stable"`
			} `json:"versions"`
		}
		if json.Unmarshal(raw, &formula) != nil || formula.Name != name || !portalTreeVersion.MatchString(formula.Versions.Stable) {
			return errIntegrity
		}
		pkg.Version = formula.Versions.Stable
		versions[pkg.Version] = true
	default:
		return errMissing
	}
	if len(versions) > portalVersionLimit || pkg.Version != "" && !versions[pkg.Version] {
		return errIntegrity
	}
	for v, available := range versions {
		entry := portalVersion{Version: v, PyPI: python[v]}
		if !available {
			yanked := true
			entry.Yanked = &yanked
		}
		pkg.Versions = append(pkg.Versions, entry)
	}
	// Lexical display order alone never defines the latest release.
	sort.Slice(pkg.Versions, func(i, j int) bool { return pkg.Versions[i].Version > pkg.Versions[j].Version })
	return nil
}

type portalPyPICatalog map[string]*portalPyPI

func (catalog portalPyPICatalog) add(name string, file pypiFile) error {
	filename := file.Filename
	if !pypiCacheFilename(name, filename) || len(file.RequiresPython) > 512 {
		return errIntegrity
	}
	var version string
	wheel := strings.HasSuffix(filename, ".whl")
	if wheel {
		version = strings.Split(filename, "-")[1]
	} else {
		stem := strings.TrimSuffix(strings.TrimSuffix(filename, ".tar.gz"), ".zip")
		version = stem[strings.LastIndexByte(stem, '-')+1:]
	}
	files := catalog[version]
	if files == nil {
		if len(catalog) >= portalVersionLimit {
			return errIntegrity
		}
		files = &portalPyPI{}
		catalog[version] = files
	}
	// Keep a fully yanked release visible, but no withdrawn file may enable a command.
	if file.Yanked != nil && file.Yanked != false {
		return nil
	}
	if !wheel {
		files.Source = true
		return nil
	}
	files.Wheel = true
	if file.RequiresPython == "" && (strings.HasSuffix(filename, "-py3-none-any.whl") ||
		strings.HasSuffix(filename, "-py2.py3-none-any.whl")) {
		files.GenericPy3 = true
	}
	return nil
}

func (repo repository) portalPythonFiles(ctx context.Context, store nativeStore, name string) (portalPyPICatalog, error) {
	catalog := make(portalPyPICatalog)
	if repo.Upstream == nil {
		index, err := pypiLoad(ctx, store)
		if err != nil {
			return nil, err
		}
		for filename, record := range index[name] {
			if err := catalog.add(name, pypiFile{Filename: filename, RequiresPython: record.RequiresPython}); err != nil {
				return nil, err
			}
		}
		return catalog, nil
	}
	raw, err := repo.portalIndex(ctx, store, "simple/"+name+"/", "", cacheIndexLimit)
	if err != nil {
		return nil, err
	}
	var project pypiProject
	if json.Unmarshal(raw, &project) != nil || project.Name != name {
		return nil, errIntegrity
	}
	for _, file := range project.Files {
		if err := catalog.add(name, file); err != nil {
			return nil, err
		}
	}
	return catalog, nil
}
