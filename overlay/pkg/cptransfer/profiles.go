// SPDX-License-Identifier: Apache-2.0

// Package cptransfer binds Harbor jobs to operator-provisioned transfer profiles.
package cptransfer

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"

	strict "sigs.k8s.io/json"

	"github.com/goharbor/harbor/src/pkg/cpmodels"
	"github.com/goharbor/harbor/src/pkg/cpsftp"
)

const configEnv = "HARBOR_TRANSFER_CONFIG"

var (
	validName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	errDisabled = errors.New("transfers are disabled")
	errConfig   = errors.New("invalid transfer profile configuration")
	// ErrChanged means the reviewed profile is no longer mounted.
	ErrChanged = errors.New("transfer profile missing or changed")
)

// Profile contains the read-only details a Harbor administrator can review.
type Profile struct {
	Name        string   `json:"name"`
	Kind        string   `json:"kind"`
	Fingerprint string   `json:"profileFingerprint,omitempty"`
	Preview     *Preview `json:"preview,omitempty"`
}

// Preview never contains a worker path, SFTP endpoint or credential.
type Preview struct {
	Source      string             `json:"source"`
	Revision    string             `json:"revision,omitempty"`
	Destination string             `json:"destination"`
	Manifest    *cpmodels.Manifest `json:"manifest,omitempty"`
}

// Keep the mounted schema and the serialized field order used by existing
// periodic jobs independent from the API response.
type profile struct {
	Name   string          `json:"name"`
	Kind   string          `json:"kind"`
	Config json.RawMessage `json:"config"`
}

func (p profile) fingerprint() string {
	// Include both the kind and the name. Never read credential files on Core.
	b, _ := json.Marshal(p) // Config is valid JSON from loadProfiles.
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func loadProfiles() ([]profile, error) {
	path := os.Getenv(configEnv)
	if path == "" {
		return nil, errDisabled
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errConfig
	}
	defer f.Close()
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit {
		return nil, errConfig
	}
	var cfg struct {
		Profiles []profile `json:"profiles"`
	}
	if problems, err := strict.UnmarshalStrict(data, &cfg); err != nil || len(problems) != 0 || cfg.Profiles == nil {
		return nil, errConfig
	}
	seen := map[string]bool{}
	for _, p := range cfg.Profiles {
		if seen[p.Name] || !validName.MatchString(p.Name) || len(p.Config) == 0 || p.Config[0] != '{' {
			return nil, errConfig
		}
		seen[p.Name] = true
		switch p.Kind {
		case "sftp":
			err = cpsftp.Validate(p.Config)
		case "model-sync":
			err = cpmodels.Validate(p.Config)
		default:
			return nil, errConfig
		}
		if err != nil {
			return nil, fmt.Errorf("%w for %s", errConfig, p.Name)
		}
	}
	return cfg.Profiles, nil
}

// preview projects only validated fields from the same snapshot we fingerprint.
// No credential reads or remote requests are needed to display a transfer.
func (p profile) preview() (*Preview, error) {
	switch p.Kind {
	case "model-sync":
		var m struct {
			Model       string             `json:"model"`
			Revision    string             `json:"revision"`
			Destination string             `json:"destination"`
			Approved    *cpmodels.Manifest `json:"approved_manifest"`
		}
		if json.Unmarshal(p.Config, &m) != nil {
			return nil, errConfig
		}
		return &Preview{Source: m.Model, Revision: m.Revision, Destination: m.Destination + ":" + m.Revision, Manifest: m.Approved}, nil
	case "sftp":
		var a struct {
			Direction  string `json:"direction"`
			Repository string `json:"repository"`
			Tag        string `json:"tag"`
			Digest     string `json:"digest"`
		}
		if json.Unmarshal(p.Config, &a) != nil {
			return nil, errConfig
		}
		v := &Preview{Source: a.Repository + ":" + a.Tag, Revision: a.Digest, Destination: "SFTP archive"}
		if a.Direction == "import" {
			v.Source, v.Destination = v.Destination, v.Source
		}
		return v, nil
	default:
		return nil, errConfig
	}
}

// List reads the current file on each call and returns administrator previews.
func List(ctx context.Context) ([]Profile, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	profiles, err := loadProfiles()
	if err != nil {
		return nil, err
	}
	result := make([]Profile, 0, len(profiles))
	for _, p := range profiles {
		preview, err := p.preview()
		if err != nil {
			return nil, err
		}
		result = append(result, Profile{Name: p.Name, Kind: p.Kind, Fingerprint: p.fingerprint(), Preview: preview})
	}
	return result, nil
}

func lookup(name string) (profile, error) {
	profiles, err := loadProfiles()
	if err != nil {
		return profile{}, err
	}
	for _, p := range profiles {
		if p.Name == name {
			return p, nil
		}
	}
	return profile{}, ErrChanged
}
