// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// A checksum route is bound to the module project's authorization, but
// its anonymous HTTPS origin and public verifier are independent of it.
type checksumDB struct {
	URL      string `json:"url"`
	Verifier string `json:"verifier"`
	base     *url.URL
	keys     note.Verifiers
	prefix   string
}

func (db *checksumDB) configure() error {
	base, err := repositoryBase(db.URL)
	if err != nil {
		return err
	}
	verifier, err := note.NewVerifier(db.Verifier)
	if err != nil || len(verifier.Name()) > 253 || !validPath(verifier.Name()) ||
		strings.HasSuffix(verifier.Name(), "/") {
		return errors.New("invalid checksum database public verifier")
	}
	host, _, _ := strings.Cut(verifier.Name(), "/")
	if !goProxyDomain.MatchString(host) {
		return errors.New("expected DNS name for checksum database")
	}
	db.base = base
	db.prefix = "sumdb/" + verifier.Name() + "/"
	db.keys = note.VerifierList(verifier)
	return nil
}

// Reject malformed replies and unsigned tree heads before caching. The Go
// client still checks record inclusion, tree consistency, and module bytes
// using its own GOSUMDB trust settings. Never modify or sign an upstream note.
func (db *checksumDB) signedHead(raw []byte, after int64) bool {
	n, err := note.Open(raw, db.keys)
	if err != nil {
		return false
	}
	tree, err := tlog.ParseTree([]byte(n.Text))
	return err == nil && tree.N > after
}

// A record may carry either the archive hash, the go.mod hash, or both.
// Reject extra records or arbitrary text under an unrelated module key.
func checksumLines(raw []byte, mod, v string) bool {
	const hashPrefix = " h1:"
	archive := []byte(mod + " " + v + hashPrefix)
	manifest := []byte(mod + " " + v + "/go.mod" + hashPrefix)
	for len(raw) > 0 {
		line, rest, ok := bytes.Cut(raw, []byte("\n"))
		if !ok {
			return false
		}
		raw = rest
		var encoded []byte
		switch {
		case archive != nil && bytes.HasPrefix(line, archive):
			encoded, archive = line[len(archive):], nil
		case manifest != nil && bytes.HasPrefix(line, manifest):
			encoded, manifest = line[len(manifest):], nil
		default:
			return false
		}
		if len(encoded) != base64.StdEncoding.EncodedLen(tlog.HashSize) {
			return false
		}
		digest, err := base64.StdEncoding.Strict().DecodeString(string(encoded))
		if err != nil || len(digest) != tlog.HashSize {
			return false
		}
	}
	return archive == nil || manifest == nil
}

func (db *checksumDB) route(name string) (cacheRoute, bool) {
	const plain = "text/plain; charset=utf-8"
	suffix, ok := strings.CutPrefix(name, db.prefix)
	if !ok || suffix == "" {
		return cacheRoute{}, false
	}
	switch {
	case suffix == "supported":
		return cacheRoute{local: []byte{}, media: plain}, true
	case suffix == "latest":
		return treeIndex(plain, func(raw []byte) bool { return db.signedHead(raw, -1) }), true
	case strings.HasPrefix(suffix, "lookup/"):
		escaped, ver, ok := strings.Cut(strings.TrimPrefix(suffix, "lookup/"), "@")
		mod, err := module.UnescapePath(escaped)
		v, vErr := module.UnescapeVersion(ver)
		if !ok || err != nil || vErr != nil || module.Check(mod, v) != nil || module.CanonicalVersion(v) != v {
			return cacheRoute{}, false
		}
		return treeIndex(plain, func(raw []byte) bool {
			id, lines, signed, err := tlog.ParseRecord(raw)
			if err != nil || id < 0 || !db.signedHead(signed, id) {
				return false
			}
			return checksumLines(lines, mod, v)
		}), true
	case strings.HasPrefix(suffix, "tile/"):
		tile, err := tlog.ParseTilePath(suffix)
		if err != nil || tile.H != 8 || tile.L > 63 || tile.N < 0 {
			return cacheRoute{}, false
		}
		if tile.L >= 0 {
			return treeIndex("application/octet-stream", func(raw []byte) bool {
				return len(raw) == tile.W*tlog.HashSize
			}), true
		}
		return treeIndex(plain, func(raw []byte) bool {
			// Data tiles concatenate formatted records without the numeric
			// ID line. Reuse the standard parser with a synthetic ID.
			for range tile.W {
				rec, rest, ok := bytes.Cut(raw, []byte("\n\n"))
				if !ok {
					return false
				}
				if _, _, _, err := tlog.ParseRecord(fmt.Appendf(nil, "0\n%s\n\n", rec)); err != nil {
					return false
				}
				raw = rest
			}
			return len(raw) == 0
		}), true
	}
	return cacheRoute{}, false
}
