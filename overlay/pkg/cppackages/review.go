// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	strict "sigs.k8s.io/json"
)

// Payload approval is opt-in. Core needs only public keys and a read-only
// directory. Approval writers and scanners never run in the registry process.
type reviewPolicy struct {
	Directory           string `json:"directory"`
	PublisherKey        string `json:"publisher_key"`
	ReviewerKey         string `json:"reviewer_key"`
	Policy              string `json:"policy"`
	MaxAge              int64  `json:"max_age_seconds"`
	MaxDatabaseAge      int64  `json:"max_database_age_seconds"`
	MinimumDatabaseTime int64  `json:"minimum_database_time,omitempty"`

	publisher, reviewer                   ed25519.PublicKey
	projectID                             int64
	project, format, origin, assetsOrigin string
	cachePrefix                           string
}

type reviewEnvelope struct {
	Subject            string `json:"subject"`
	PublisherSignature string `json:"publisher_signature"`
	Review             string `json:"review"`
	ReviewerSignature  string `json:"reviewer_signature"`
}

type packageSubject struct {
	ProjectID    int64   `json:"project_id"`
	Project      string  `json:"project"`
	Format       string  `json:"format"`
	Origin       string  `json:"origin"`
	AssetsOrigin *string `json:"assets_origin"`
	Path         string  `json:"path"`
	Digest       string  `json:"digest"`
}

type packageDecision struct {
	SubjectDigest     string `json:"subject_digest"`
	Verdict           string `json:"verdict"`
	ReviewedAt        int64  `json:"reviewed_at"`
	ExpiresAt         int64  `json:"expires_at"`
	Scanner           string `json:"scanner"`
	ScannerVersion    string `json:"scanner_version"`
	DatabaseUpdatedAt int64  `json:"database_updated_at"`
	ReportDigest      string `json:"report_digest"`
	Policy            string `json:"policy"`
	Findings          *int64 `json:"findings"`
}

const (
	subjectDomain   = "harbor-package-subject-v1\n"
	reviewDomain    = "harbor-package-review-v1\n"
	maxEvidenceSize = 64 << 10
)

var (
	errPackageReview = errors.New("package approval required")
	reviewLabel      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

func strictReview(raw []byte, dst any) bool {
	if !utf8.Valid(raw) || len(bytes.TrimSpace(raw)) == 0 {
		return false
	}
	issues, err := strict.UnmarshalStrict(raw, dst)
	return err == nil && len(issues) == 0
}

func reviewBytes(encoded string) []byte {
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != encoded {
		return nil
	}
	return raw
}

func (repo *repository) configureReview() error {
	if repo.Review == nil {
		return nil
	}
	if repo.Storage != "harbor" {
		return errors.New("package review requires Harbor storage")
	}
	var p reviewPolicy
	if !strictReview(repo.Review, &p) || !reviewLabel.MatchString(p.Policy) ||
		!filepath.IsAbs(p.Directory) || p.MaxAge < 1 || p.MaxAge > 7*86400 ||
		p.MaxDatabaseAge < 1 || p.MaxDatabaseAge > 30*86400 || p.MinimumDatabaseTime < 0 {
		return errors.New("invalid package review configuration")
	}
	if info, err := os.Stat(p.Directory); err != nil || !info.IsDir() {
		return errors.New("package review directory unavailable")
	}
	p.publisher, p.reviewer = reviewBytes(p.PublisherKey), reviewBytes(p.ReviewerKey)
	zero := make([]byte, ed25519.PublicKeySize)
	if len(p.publisher) != ed25519.PublicKeySize || len(p.reviewer) != ed25519.PublicKeySize ||
		bytes.Equal(p.publisher, p.reviewer) || bytes.Equal(p.publisher, zero) || bytes.Equal(p.reviewer, zero) {
		return errors.New("package review requires distinct publisher and reviewer public keys")
	}
	p.projectID, p.project, p.format = repo.ID, repo.Project, repo.Format
	p.origin = repo.URL
	if repo.Upstream != nil {
		p.origin, p.assetsOrigin = repo.Upstream.URL, repo.Upstream.AssetsURL
		p.cachePrefix = repo.cachePrefix()
	}
	repo.review = &p
	return nil
}

// A linked lookup may not lose a parent's trust constraints. The chosen
// destination must still provide an approval specific to its own project.
func (p *reviewPolicy) permitsLink(next *reviewPolicy) bool {
	return p == nil || next != nil && p.Policy == next.Policy &&
		p.PublisherKey == next.PublisherKey && p.ReviewerKey == next.ReviewerKey &&
		next.MaxAge <= p.MaxAge && next.MaxDatabaseAge <= p.MaxDatabaseAge &&
		next.MinimumDatabaseTime >= p.MinimumDatabaseTime
}

func (p *reviewPolicy) evidenceName(path, digest string) string {
	identity := strings.Join([]string{strconv.FormatInt(p.projectID, 10), p.project, p.format,
		p.origin, p.assetsOrigin, path, digest}, "\n")
	return fmt.Sprintf("%x.json", sha256.Sum256([]byte(identity)))
}

// Read through the mounted root for each decision. Never retain a positive
// result across requests. A projection can replace the whole file atomically.
func (p *reviewPolicy) allows(path, digest string, now int64) bool {
	root, err := os.OpenRoot(p.Directory)
	if err != nil {
		return false
	}
	defer root.Close()
	name := p.evidenceName(path, digest)
	info, err := root.Stat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxEvidenceSize {
		return false
	}
	file, err := root.Open(name)
	if err != nil {
		return false
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxEvidenceSize+1))
	if err != nil || len(raw) > maxEvidenceSize {
		return false
	}
	return p.approved(raw, path, digest, now)
}

func (p *reviewPolicy) approved(raw []byte, path, digest string, now int64) bool {
	var evidence reviewEnvelope
	if !strictReview(raw, &evidence) {
		return false
	}
	subject, decision := reviewBytes(evidence.Subject), reviewBytes(evidence.Review)
	// Each signature covers the exact bytes, independent of JSON key order.
	// The review commits to the signed subject, never just a package name.
	if !ed25519.Verify(p.publisher, append([]byte(subjectDomain), subject...), reviewBytes(evidence.PublisherSignature)) ||
		!ed25519.Verify(p.reviewer, append([]byte(reviewDomain), decision...), reviewBytes(evidence.ReviewerSignature)) {
		return false
	}
	var s packageSubject
	if !strictReview(subject, &s) || s.ProjectID != p.projectID || s.Project != p.project ||
		s.Format != p.format || s.Path != path || s.Origin != p.origin ||
		s.AssetsOrigin == nil || *s.AssetsOrigin != p.assetsOrigin ||
		!ociDigest.MatchString(digest) || s.Digest != digest {
		return false
	}
	var d packageDecision
	if !strictReview(decision, &d) || d.SubjectDigest != fmt.Sprintf("sha256:%x", sha256.Sum256(subject)) ||
		d.Verdict != "approve" || d.Policy != p.Policy || d.Scanner != "trivy" ||
		!reviewLabel.MatchString(d.ScannerVersion) || !ociDigest.MatchString(d.ReportDigest) ||
		d.Findings == nil || *d.Findings != 0 {
		return false
	}
	return d.ReviewedAt > 0 && d.ReviewedAt <= now && d.ExpiresAt > now &&
		d.ExpiresAt-d.ReviewedAt <= p.MaxAge &&
		d.DatabaseUpdatedAt > 0 && d.DatabaseUpdatedAt <= d.ReviewedAt &&
		d.DatabaseUpdatedAt >= p.MinimumDatabaseTime && now-d.DatabaseUpdatedAt <= p.MaxDatabaseAge
}

// All immutable objects, including raw auxiliary files, cross this boundary.
// The gateway reserves .meta/ for mutable protocol indices and cache stamps.
// Neither public package paths nor _seed targets can begin with a dot.
func (p *reviewPolicy) check(key, digest string) error {
	if p == nil || strings.HasPrefix(key, ".meta/") {
		return nil
	}
	path, ok := strings.CutPrefix(key, p.cachePrefix)
	if !ok || path == "" || strings.HasPrefix(path, ".") || !p.allows(path, digest, time.Now().Unix()) {
		return errPackageReview
	}
	return nil
}
