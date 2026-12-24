// SPDX-License-Identifier: Apache-2.0

// Package cpsftp transfers one digest-pinned OCI graph between Harbor and SFTP.
package cpsftp

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	strict "sigs.k8s.io/json"
)

type config struct {
	Direction      string `json:"direction"`
	Repository     string `json:"repository"`
	Tag            string `json:"tag"`
	Digest         string `json:"digest"`
	RobotFile      string `json:"robot_file"`
	RegistryCAFile string `json:"registry_ca_file"`
	Address        string `json:"sftp_address"`
	User           string `json:"sftp_user"`
	KeyFile        string `json:"sftp_key_file"`
	HostKey        string `json:"sftp_host_key"`
	Directory      string `json:"directory"`
	MaxBytes       int64  `json:"max_bytes"`
	ref            name.Tag
}

var (
	hostPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]*$`)
	userPattern = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_.-]*$`)
	dirPattern  = regexp.MustCompile(`^(/[a-zA-Z0-9_.-]+)+$`)
	repoPattern = regexp.MustCompile(`^[a-z0-9]+((\.|__?|-+)[a-z0-9]+)*$`)
)

func safePath(p string) bool {
	return p != "/" && path.IsAbs(p) && p == path.Clean(p) && !strings.ContainsRune(p, 0)
}

func validAddress(s string) bool {
	h, p, err := net.SplitHostPort(s)
	n, numErr := strconv.ParseUint(p, 10, 16)
	return err == nil && numErr == nil && n > 0 && (hostPattern.MatchString(h) || net.ParseIP(h) != nil)
}

func parse(raw json.RawMessage) (config, error) {
	var c config
	if problems, err := strict.UnmarshalStrict(raw, &c); err != nil || len(problems) > 0 {
		return c, errors.New("invalid SFTP profile JSON")
	}
	if c.Direction != "export" && c.Direction != "import" {
		return c, errors.New("expected export or import")
	}
	if c.Direction == "import" || c.Digest != "" {
		if _, err := v1.NewHash(c.Digest); err != nil {
			return c, errors.New("expected a pinned SHA-256 digest")
		}
	}
	ref, err := name.NewTag(c.Repository+":"+c.Tag, name.StrictValidation)
	parts := strings.Split(c.Repository, "/")
	if err != nil || len(parts) < 3 || ref.Context().Name() != c.Repository || ref.TagStr() != c.Tag ||
		!(hostPattern.MatchString(parts[0]) || validAddress(parts[0])) {
		return c, errors.New("expected registry/project/repository and tag")
	}
	for _, p := range parts[1:] {
		if !repoPattern.MatchString(p) {
			return c, errors.New("invalid repository path")
		}
	}
	c.ref = ref
	if !safePath(c.RobotFile) || !safePath(c.KeyFile) || (c.RegistryCAFile != "" && !safePath(c.RegistryCAFile)) {
		return c, errors.New("expected absolute mounted file paths")
	}
	if !safePath(c.Directory) || !dirPattern.MatchString(c.Directory) || !validAddress(c.Address) || !userPattern.MatchString(c.User) {
		return c, errors.New("invalid SFTP destination")
	}
	fp, ok := strings.CutPrefix(c.HostKey, "SHA256:")
	decoded, err := base64.RawStdEncoding.Strict().DecodeString(fp)
	if !ok || err != nil || len(decoded) != 32 || base64.RawStdEncoding.EncodeToString(decoded) != fp {
		return c, errors.New("expected a pinned SHA256 SSH host key fingerprint")
	}
	if c.MaxBytes == 0 {
		c.MaxBytes = 20 << 30
	}
	if c.MaxBytes < 1 || c.MaxBytes > 1<<40 {
		return c, errors.New("invalid archive byte limit")
	}
	return c, nil
}

// Validate only checks administrator-provided settings. Core needs no credential mounts.
func Validate(raw json.RawMessage) error {
	_, err := parse(raw)
	return err
}

func mounted(path string) ([]byte, error) {
	const limit = 1 << 20
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("invalid credential file")
	}
	content, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(content) == 0 || len(content) > limit {
		return nil, errors.New("cannot read credential file")
	}
	return content, nil
}
