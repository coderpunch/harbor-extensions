// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"encoding/json"
	"regexp"
	"strings"
)

// With HOMEBREW_ARTIFACT_DOMAIN the client preserves the GHCR bottle path
// relative to the mirror. Homebrew maps e.g. openssl@3 to openssl/3 and
// uses x in place of +. Accept only Homebrew Core, never generic OCI
// repositories, arbitrary source downloads or locations from annotations.
const (
	brewImagePath  = "^v2/homebrew/core/[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[0-9]+(?:[.][0-9]+)*)?"
	brewIndexMedia = "application/vnd.oci.image.index.v1+json"
)

var (
	brewOCIBlob     = regexp.MustCompile(brewImagePath + "/blobs/sha256:[a-f0-9]{64}$")
	brewOCIManifest = regexp.MustCompile(brewImagePath + "/manifests/[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$")
)

// The only exception to the generic path grammar is a complete, lowercase
// digest as the last segment of a core bottle request on a cache route.
func validBrewBlobPath(name string) bool { return brewOCIBlob.MatchString(name) }

func brewOCI(name string) (cacheRoute, bool) {
	switch {
	case validBrewBlobPath(name):
		route := treeArchive("\x1f\x8b\x08")
		route.digest = name[strings.LastIndexByte(name, '/')+1:]
		route.media = "application/gzip"
		return route, true
	case brewOCIManifest.MatchString(name):
		route := treeIndex(brewIndexMedia, brewIndex)
		route.accept = brewIndexMedia
		return route, true
	}
	return cacheRoute{}, false
}

// The tagged OCI index is mutable. Return the original bytes, including the
// platform annotations used by Homebrew to match a formula's bottle checksum
// and parse the build tab. Only the client determines which platform to use.
func brewIndex(raw []byte) bool {
	var index struct {
		SchemaVersion int
		MediaType     string
		Manifests     []struct {
			Digest      string
			MediaType   string
			Size        int64
			Annotations map[string]string
		}
	}
	if json.Unmarshal(raw, &index) != nil || index.SchemaVersion != 2 ||
		index.MediaType != "" && index.MediaType != brewIndexMedia ||
		len(index.Manifests) == 0 {
		return false
	}
	found := false
	for _, entry := range index.Manifests {
		if !ociDigest.MatchString(entry.Digest) || entry.Size < 1 {
			return false
		}
		// Ignore auxiliary descriptors that do not advertise a bottle.
		sum, ok := entry.Annotations["sh.brew.bottle.digest"]
		if !ok {
			continue
		}
		tab := strings.TrimSpace(entry.Annotations["sh.brew.tab"])
		if entry.MediaType != "application/vnd.oci.image.manifest.v1+json" ||
			!ociDigest.MatchString("sha256:"+sum) ||
			entry.Annotations["org.opencontainers.image.ref.name"] == "" ||
			!strings.HasPrefix(tab, "{") || !json.Valid([]byte(tab)) {
			return false
		}
		found = true
	}
	return found
}
