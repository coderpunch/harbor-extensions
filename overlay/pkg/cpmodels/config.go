// SPDX-License-Identifier: Apache-2.0

// Package cpmodels stages a pinned model as a ModelPack artifact for Harbor.
package cpmodels

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	strict "sigs.k8s.io/json"
)

type profile struct {
	Model          string    `json:"model"`
	Revision       string    `json:"revision"`
	Destination    string    `json:"destination"`
	Licenses       []string  `json:"allow_licenses"`
	Include        []string  `json:"include"`
	Exclude        []string  `json:"exclude"`
	Approved       *Manifest `json:"approved_manifest"`
	MaxBytes       int64     `json:"max_bytes"`
	RobotFile      string    `json:"robot_file"`
	HubTokenFile   string    `json:"hf_token_file"`
	RegistryCAFile string    `json:"registry_ca_file"`
}

var (
	hostPattern    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]*$`)
	segmentPattern = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*$`)
	repoPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$`)
	commitPattern  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	digestPattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	licensePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+_-]{0,127}$`)
	filenamePart   = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_. +@-]*$`)
	// Only literal path characters, * and ? have identical semantics in the
	// Python preview and Go worker. Bracket negation and escaping differ.
	globPattern = regexp.MustCompile(`^[a-zA-Z0-9_./ +@*?-]{1,512}$`)
)

func decode(raw []byte, dst any) bool {
	problems, err := strict.UnmarshalStrict(raw, dst)
	return err == nil && len(problems) == 0
}

func validRepository(tag name.Tag) bool {
	host, port, explicit := strings.Cut(tag.RegistryStr(), ":")
	if !hostPattern.MatchString(host) || strings.Contains(host, "..") || strings.HasSuffix(host, ".") {
		return false
	}
	if explicit {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return false
		}
	}
	parts := strings.Split(tag.RepositoryStr(), "/")
	if len(parts) < 2 {
		return false
	}
	for _, part := range parts {
		if !segmentPattern.MatchString(part) {
			return false
		}
	}
	return true
}

// Validate runs in Core, where worker credentials must not be mounted.
func Validate(config json.RawMessage) error {
	_, _, err := parse(config)
	return err
}

func parse(raw json.RawMessage) (profile, name.Tag, error) {
	var p profile
	if len(raw) > 1<<20 || !decode(raw, &p) || !repoPattern.MatchString(p.Model) ||
		len(p.Model) > 256 || !commitPattern.MatchString(p.Revision) {
		return p, name.Tag{}, errors.New("model-sync requires owner/model and a full lowercase commit")
	}
	tag, err := name.NewTag(p.Destination+":"+p.Revision, name.StrictValidation)
	if err != nil || tag.Name() != p.Destination+":"+p.Revision || !validRepository(tag) {
		return p, name.Tag{}, errors.New("model-sync requires a registry host and project/repository without a tag")
	}
	if p.RobotFile == "" {
		return p, tag, errors.New("model-sync robot_file is required")
	}
	for _, f := range []string{p.RobotFile, p.HubTokenFile, p.RegistryCAFile} {
		if f != "" && (!path.IsAbs(f) || path.Clean(f) != f || f == "/" || strings.ContainsAny(f, "\x00\r\n")) {
			return p, tag, errors.New("model-sync credential and CA paths must be absolute and clean")
		}
	}
	if p.MaxBytes == 0 {
		p.MaxBytes = 10 << 30
	}
	if p.MaxBytes < 1 || p.MaxBytes > 1<<40 || len(p.Licenses) == 0 || len(p.Licenses) > 64 ||
		len(p.Include) == 0 || len(p.Include)+len(p.Exclude) > 64 {
		return p, tag, errors.New("model-sync requires bounded max_bytes, allow_licenses and include patterns")
	}
	for _, id := range p.Licenses {
		if !licensePattern.MatchString(id) {
			return p, tag, errors.New("invalid allow_licenses identifier")
		}
	}
	for _, patterns := range [][]string{p.Include, p.Exclude} {
		for _, g := range patterns {
			if !globPattern.MatchString(g) {
				return p, tag, errors.New("invalid model file glob")
			}
		}
	}
	if err := p.verifyApproval(); err != nil {
		return p, name.Tag{}, err
	}
	return p, tag, nil
}

func readFile(filename string, limit int64) ([]byte, error) {
	if info, err := os.Stat(filename); err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("expected a regular model-sync credential or CA file")
	}
	file, err := os.Open(filename)
	if err != nil {
		return nil, errors.New("cannot open model-sync credential or CA file")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("invalid model-sync credential or CA file")
	}
	b, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(b) == 0 || int64(len(b)) > limit {
		return nil, errors.New("cannot read model-sync credential or CA file")
	}
	return b, nil
}
