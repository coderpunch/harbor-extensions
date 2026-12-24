// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"encoding/base64"
	"encoding/hex"
	"path"
	"regexp"
	"strconv"
	"strings"
)

const nixAlphabet = "0123456789abcdfghijklmnpqrsvwxyz"

var (
	nixStoreHash = regexp.MustCompile("^[" + nixAlphabet + "]{32}$")
	nixStoreName = regexp.MustCompile("^[a-zA-Z0-9+._?=-]{1,211}$")
)

func (repo repository) nixCache(key string) (cacheRoute, bool) {
	if key == "nix-cache-info" {
		return cacheRoute{media: "text/plain", index: nixCacheInfo}, true
	}
	if hash, ok := strings.CutSuffix(key, ".narinfo"); ok && nixStoreHash.MatchString(hash) {
		return cacheRoute{media: "text/x-nix-narinfo", index: func(data []byte) (cacheIndex, error) {
			return nixNarInfo(hash, data)
		}}, true
	}
	parts := strings.Split(key, "/")
	if len(parts) != 3 || parts[0] != "nar" || !nixStoreHash.MatchString(parts[1]) || !nixArchivePath("nar/"+parts[2]) {
		return cacheRoute{}, false
	}
	return cacheRoute{parent: parts[1] + ".narinfo"}, true
}

func nixArchivePath(p string) bool {
	return len(p) <= 255 && strings.HasPrefix(p, "nar/") && nixObject.MatchString(p)
}

func nixFields(data []byte) (map[string]string, error) {
	if len(data) == 0 || len(data) > 1<<20 || data[len(data)-1] != '\n' {
		return nil, errIntegrity
	}
	fields := make(map[string]string)
	for line := range strings.SplitSeq(string(data[:len(data)-1]), "\n") {
		k, v, ok := strings.Cut(line, ": ")
		if !ok || k == "" || strings.ContainsAny(k, " :\t") || strings.ContainsAny(line, "\r\x00") {
			return nil, errIntegrity
		}
		if _, exists := fields[k]; exists && k != "Sig" {
			return nil, errIntegrity
		}
		fields[k] = v
	}
	return fields, nil
}

func nixCacheInfo(data []byte) (cacheIndex, error) {
	f, err := nixFields(data)
	if err != nil || !nixStoreDir(f["StoreDir"]) {
		return cacheIndex{}, errIntegrity
	}
	for key, v := range f {
		switch key {
		case "StoreDir":
		case "Priority":
			if _, err := strconv.ParseInt(v, 10, 32); err != nil {
				return cacheIndex{}, errIntegrity
			}
		case "WantMassQuery":
			if v != "0" && v != "1" {
				return cacheIndex{}, errIntegrity
			}
		default:
			return cacheIndex{}, errIntegrity
		}
	}
	return cacheIndex{data: data}, nil
}

func nixStoreDir(dir string) bool {
	return path.IsAbs(dir) && dir != "/" && path.Clean(dir) == dir && validPath(dir[1:])
}

type nixRecord struct {
	storePath string
	narHash   string
	narSize   uint64
	archive   cacheFile
}

// Both the cache and the Portal must check that StorePath matches the requested hash.
func parseNixRecord(hash string, data []byte) (nixRecord, error) {
	f, err := nixFields(data)
	if err != nil {
		return nixRecord{}, err
	}
	store := f["StorePath"]
	name, ok := strings.CutPrefix(path.Base(store), hash+"-")
	if !ok || !nixStoreName.MatchString(name) || path.Clean(store) != store || !nixStoreDir(path.Dir(store)) {
		return nixRecord{}, errIntegrity
	}
	remote := f["URL"]
	if !nixArchivePath(remote) {
		return nixRecord{}, errIntegrity
	}
	fileSize, err := strconv.ParseInt(f["FileSize"], 10, 64)
	if err != nil || fileSize <= 0 || fileSize > maxUpload {
		return nixRecord{}, errIntegrity
	}
	narSize, err := strconv.ParseUint(f["NarSize"], 10, 64)
	digest, narDigest := nixSHA256(f["FileHash"]), nixSHA256(f["NarHash"])
	if err != nil || narSize == 0 || digest == "" || narDigest == "" ||
		f["Compression"] == "none" && (digest != narDigest || fileSize != int64(narSize)) {
		return nixRecord{}, errIntegrity
	}
	return nixRecord{
		storePath: store, narHash: narDigest, narSize: narSize,
		archive: cacheFile{path: remote, digest: digest, size: fileSize},
	}, nil
}

// Nix signatures bind the store path, NAR hash, size and references. Preserve
// those fields verbatim while linking the transport URL to this exact narinfo.
func nixNarInfo(hash string, data []byte) (cacheIndex, error) {
	record, err := parseNixRecord(hash, data)
	if err != nil {
		return cacheIndex{}, err
	}
	local := "nar/" + hash + "/" + path.Base(record.archive.path)
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "URL: ") {
			lines[i] = "URL: " + local
			break
		}
	}
	return cacheIndex{data: []byte(strings.Join(lines, "\n")), files: map[string]cacheFile{
		local: record.archive,
	}}, nil
}

// Normalize the compressed FileHash before any NAR is admitted to Harbor.
// Nix32 encodes a little-endian integer using its own base32 alphabet.
func nixSHA256(s string) string {
	if raw, ok := strings.CutPrefix(s, "sha256-"); ok && len(raw) == 44 {
		digest, err := base64.StdEncoding.Strict().DecodeString(raw)
		if err == nil && len(digest) == 32 {
			return "sha256:" + hex.EncodeToString(digest)
		}
		return ""
	}
	raw, ok := strings.CutPrefix(s, "sha256:")
	if !ok {
		return ""
	}
	if len(raw) == 64 {
		if _, err := hex.DecodeString(raw); err == nil {
			return "sha256:" + strings.ToLower(raw)
		}
		return ""
	}
	if len(raw) != 52 || raw[0] > '1' {
		return ""
	}
	var digest [32]byte
	for i := 0; i < len(raw); i++ {
		n := strings.IndexByte(nixAlphabet, raw[len(raw)-1-i])
		if n < 0 {
			return ""
		}
		off, shift := i*5/8, i*5%8
		digest[off] |= byte(n << shift)
		if shift > 3 && off+1 < len(digest) {
			digest[off+1] |= byte(n >> (8 - shift))
		}
	}
	return "sha256:" + hex.EncodeToString(digest[:])
}
