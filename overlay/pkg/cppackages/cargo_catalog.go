// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"
	"github.com/beego/beego/v2/client/orm"
	strict "sigs.k8s.io/json"
)

// Discover names from the tags Harbor already maintains. Pull the current
// digest-verified index through the normal storage client before returning a
// result. No second catalog, write-side race or reindex of older crates.
const cargoCatalogSQL = `
SELECT a.annotations->>'org.coderpunch.package.path' AS key, t.name
FROM public.artifact a
JOIN public.tag t ON t.artifact_id=a.id AND t.repository_id=a.repository_id
JOIN public.project p ON p.project_id=a.project_id
WHERE a.project_id=$1 AND p.name=$2 AND NOT p.deleted AND a.repository_name=$3
  AND octet_length(a.annotations->>'org.coderpunch.package.path') BETWEEN 3 AND 256
  AND (t.name LIKE 'm-%' OR t.name LIKE 'p-%')
  AND (CASE WHEN $4::text='' THEN
       a.annotations->>'org.coderpunch.package.path' ~ '^([.]meta/)?[a-z0-9_-]{1,2}/'
       ELSE starts_with(a.annotations->>'org.coderpunch.package.path',$4::text) END)
  AND strpos(split_part(a.annotations->>'org.coderpunch.package.path','/',-1),$5)>0
LIMIT 2049`

var errCargoBroad = errors.New("narrow the Cargo search")

func (repo repository) cargoCandidates(ctx context.Context, db *sql.DB, term string) ([]string, error) {
	var root string
	if repo.Upstream != nil {
		root = ".meta/" + repo.cachePrefix()
	}
	rows, err := db.QueryContext(ctx, cargoCatalogSQL, repo.ID, repo.Project, repo.Project+"/cp-packages/cargo", root, term)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	found := map[string]bool{}
	names := []string{}
	for n := 0; rows.Next(); n++ {
		if n >= 2048 {
			return nil, errCargoBroad
		}
		var key, tag string
		if err := rows.Scan(&key, &tag); err != nil {
			return nil, err
		}
		name := key[strings.LastIndexByte(key, '/')+1:]
		shard := cargoIndexPath(name)
		if shard == "" || found[name] || tag != objectTag(key) {
			continue
		}
		if root != "" {
			if key != root+shard {
				continue
			}
		} else if key != ".meta/"+shard && key != shard {
			continue
		}
		found[name] = true
		names = append(names, name)
	}
	sort.Strings(names)
	return names, rows.Err()
}

type cargoLookup func(context.Context, repository, string) ([]string, error)

func cargoNames(ctx context.Context, repo repository, term string) ([]string, error) {
	db, err := orm.GetDB("default")
	if err != nil {
		return nil, err
	}
	return repo.cargoCandidates(ctx, db, term)
}

type cargoSearchRow struct {
	Name        string `json:"name"`
	MaxVersion  string `json:"max_version"`
	Description string `json:"description"`
}

type cargoRelease struct {
	Name     string `json:"name"`
	Version  string `json:"vers"`
	Checksum string `json:"cksum"`
	Yanked   *bool  `json:"yanked"`
}

// Verify sparse release identities before showing them in either Cargo or
// the Portal. Every version must use the spelling of the first publication.
func parseCargoIndex(shard string, data []byte) ([]cargoRelease, error) {
	if shard == "" || len(data) == 0 || len(data) > cargoMaxIndex {
		return nil, errIntegrity
	}
	seen := make(map[string]bool)
	var releases []cargoRelease
	for line := range bytes.Lines(data) {
		var rec cargoRelease
		issues, err := strict.UnmarshalStrict(line, &rec, strict.DisallowDuplicateFields)
		rec.Checksum = strings.ToLower(rec.Checksum)
		if err != nil || len(issues) > 0 || rec.Yanked == nil || !cargoCacheVersion(rec.Version) ||
			cargoIndexPath(rec.Name) != shard || len(releases) > 0 && releases[0].Name != rec.Name ||
			!ociDigest.MatchString("sha256:"+rec.Checksum) {
			return nil, errIntegrity
		}
		version, _, _ := strings.Cut(rec.Version, "+")
		if seen[version] {
			return nil, errIntegrity
		}
		seen[version] = true
		releases = append(releases, rec)
	}
	return releases, nil
}

// An empty MaxVersion means all releases have been yanked. The index
// still has an owner and still shadows a linked crate of the same name.
func summarizeCargo(shard string, data []byte) (cargoSearchRow, error) {
	var row cargoSearchRow
	releases, err := parseCargoIndex(shard, data)
	if err != nil {
		return row, err
	}
	var best *semver.Version
	for _, rec := range releases {
		row.Name = rec.Name
		if *rec.Yanked {
			continue
		}
		current, _ := semver.StrictNewVersion(rec.Version)
		if best == nil || current.GreaterThan(best) {
			best = current
			row.MaxVersion = rec.Version
		}
	}
	return row, nil
}

func (repo repository) cargoSummary(ctx context.Context, store packageStore, name string) (cargoSearchRow, error) {
	var row cargoSearchRow
	shard := cargoIndexPath(name)
	if shard == "" {
		return row, errMissing
	}
	var data []byte
	var err error
	if repo.Upstream != nil {
		// Search never discloses a query to an origin. Read only a warm
		// entry belonging to this exact route and credential scope.
		native, ok := store.(nativeStore)
		if !ok {
			return row, errRegistry
		}
		c := packageCache{repo: repo, store: native}
		var age time.Duration
		data, age, err = c.previous(ctx, repo.indexCacheKey(shard))
		if err != nil {
			return row, err
		}
		if data == nil {
			return row, errMissing
		}
		if age >= time.Duration(repo.refreshSeconds(ctx))*time.Second {
			if repo.linkedRoot != "" {
				return row, errUnavailable
			}
			return row, errMissing
		}
		if _, err = repo.cargoCacheIndex(shard, data); err != nil {
			return row, err
		}
	} else {
		data, err = store.Load(ctx, ".meta/"+shard, cargoMaxIndex)
		if errors.Is(err, errMissing) {
			data, err = store.Load(ctx, shard, cargoMaxIndex)
		}
	}
	if err != nil {
		return row, err
	}
	row, err = summarizeCargo(shard, data)
	row.Description = fmt.Sprintf("Harbor project %s", repo.Project)
	return row, err
}
