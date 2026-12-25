// SPDX-License-Identifier: Apache-2.0

package cpmodels

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	model "github.com/modelpack/model-spec/specs-go/v1"
)

// Manifest is the operator-reviewed snapshot exposed in the Portal. Its
// digest commits to both endpoints, the exact commit and all selected input
// objects. It is distinct from the digest of the final OCI artifact.
type Manifest struct {
	Digest   string         `json:"digest"`
	Files    []ManifestFile `json:"files"`
	Licenses []string       `json:"licenses"`
}

// ManifestFile uses a pointer to distinguish an empty file from a missing size.
// Fields are in canonical JSON key order for the Python and Portal verifiers.
type ManifestFile struct {
	Object string `json:"object"`
	Path   string `json:"path"`
	Size   *int64 `json:"size"`
}

func (p profile) selectionDigest(files []ManifestFile, licenses []string) string {
	// All values have an ASCII grammar. json.Marshal sorts map keys. Keep
	// the order of the license list as it also appears in the ModelPack.
	data, _ := json.Marshal(map[string]any{
		"destination": p.Destination, "files": files, "licenses": licenses,
		"model": p.Model, "revision": p.Revision,
	})
	return fmt.Sprintf("sha256:%x", sha256.Sum256(data))
}

func (p profile) verifyApproval() error {
	m := p.Approved
	if m == nil || len(m.Files) == 0 || len(m.Files) > 4096 || len(m.Licenses) == 0 || len(m.Licenses) > 64 {
		return errors.New("model-sync requires a reviewed file manifest")
	}
	for _, id := range m.Licenses {
		if !slices.Contains(p.Licenses, id) {
			return errors.New("unapproved manifest license")
		}
	}
	seen := map[string]bool{}
	left := p.MaxBytes
	last := ""
	weight := false
	for _, f := range m.Files {
		kind, digest, ok := strings.Cut(f.Object, ":")
		if !ok || !(kind == "git" && commitPattern.MatchString(digest) || kind == "sha256" && digestPattern.MatchString(digest)) {
			return errors.New("invalid model object ID")
		}
		if f.Path <= last || len(f.Path) > 512 || media(f.Path) == "" ||
			!matches(p.Include, f.Path) || matches(p.Exclude, f.Path) ||
			f.Size == nil || *f.Size < 0 || *f.Size > left {
			return errors.New("invalid model file selection")
		}
		for _, component := range strings.Split(f.Path, "/") {
			if !filenamePart.MatchString(component) {
				return errors.New("invalid model file path")
			}
		}
		for dir := path.Dir(f.Path); dir != "."; dir = path.Dir(dir) {
			if seen[dir] {
				return errors.New("conflicting file and directory")
			}
		}
		seen[f.Path] = true
		weight = weight || media(f.Path) == model.MediaTypeModelWeightRaw
		last = f.Path
		left -= *f.Size
	}
	if !weight || m.Digest != p.selectionDigest(m.Files, m.Licenses) {
		return errors.New("invalid model manifest or approval digest")
	}
	return nil
}

func (p profile) matchesApproval(files []file, licenses []string) bool {
	if p.Approved == nil || len(files) != len(p.Approved.Files) || !slices.Equal(licenses, p.Approved.Licenses) {
		return false
	}
	for i, f := range files {
		object := "git:" + f.Git
		if f.LFS != nil {
			object = "sha256:" + f.LFS.SHA
		}
		approved := p.Approved.Files[i]
		if approved.Path != f.Name || approved.Object != object || *approved.Size != *f.Size {
			return false
		}
	}
	return true
}
