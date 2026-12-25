// SPDX-License-Identifier: Apache-2.0

package cpreports

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type metrics struct {
	Artifacts int `json:"artifacts"`
	Scanned   int `json:"scanned"`
	Stale     int `json:"stale"`
	Failed    int `json:"failed"`
	Pending   int `json:"pending"`
	Missing   int `json:"missing"`
	Passing   int `json:"passing"`
	Critical  int `json:"critical"`
	High      int `json:"high"`
	Medium    int `json:"medium"`
	Low       int `json:"low"`
	Unknown   int `json:"unknown"`
	None      int `json:"none"`
	Fixable   int `json:"fixable"`
}

type project struct {
	metrics
	ID       int    `json:"id"`
	Name     string `json:"name"`
	Private  bool   `json:"private"`
	AutoScan bool   `json:"auto_scan"`
	Prevent  bool   `json:"prevent_vulnerable"`
}

type summary struct {
	metrics
	Projects int `json:"projects"`
	Private  int `json:"private"`
	AutoScan int `json:"auto_scan"`
	Prevent  int `json:"prevent_vulnerable"`
}

func (s *summary) add(p project) {
	s.Projects++
	if p.Private {
		s.Private++
	}
	if p.AutoScan {
		s.AutoScan++
	}
	if p.Prevent {
		s.Prevent++
	}
	s.Artifacts += p.Artifacts
	s.Scanned += p.Scanned
	s.Stale += p.Stale
	s.Failed += p.Failed
	s.Pending += p.Pending
	s.Missing += p.Missing
	s.Passing += p.Passing
	s.Critical += p.Critical
	s.High += p.High
	s.Medium += p.Medium
	s.Low += p.Low
	s.Unknown += p.Unknown
	s.None += p.None
	s.Fixable += p.Fixable
}

type report struct {
	GeneratedAt   time.Time         `json:"generated_at"`
	MaxAgeHours   int               `json:"max_age_hours"`
	Organization  string            `json:"organization"`
	Organizations bool              `json:"organizations_enabled"`
	Summary       summary           `json:"summary"`
	Projects      []project         `json:"projects"`
	Findings      []json.RawMessage `json:"findings"`
	Total         int               `json:"total"`
	Offset        int               `json:"offset"`
	Limit         int               `json:"limit"`
}

var findingColumns = []string{"project_id", "project", "repository", "digest", "cve", "package", "version", "fixed_version", "severity", "scanned_at", "scanner_uuid", "report_uuid", "mime_type", "scan_generated_at", "observed_at", "organization"}
var coverageColumns = []string{"project_id", "project", "repository", "digest", "status", "scanned_at", "passing", "critical", "high", "medium", "low", "unknown", "none", "fixable", "scanner_uuid", "report_uuid", "mime_type", "scan_generated_at", "observed_at", "organization"}

// Quote every cell, double embedded quotes and force formula-like values to
// text, including when preceded by invisible space or format characters.
func writeCSV(b *bytes.Buffer, fields []string) {
	for i, v := range fields {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('"')
		trimmed := strings.TrimLeftFunc(v, func(r rune) bool {
			return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
		})
		r, _ := utf8.DecodeRuneInString(trimmed)
		if strings.ContainsRune("=+-@＝＋－＠", r) || strings.ContainsAny(v[:len(v)-len(trimmed)], "\t\r\n") {
			b.WriteByte('\'')
		}
		b.WriteString(strings.ReplaceAll(v, `"`, `""`))
		b.WriteByte('"')
	}
	b.WriteString("\r\n")
}

func exportRow(b *bytes.Buffer, columns []string, raw []byte) error {
	var cells map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&cells); err != nil {
		return err
	}
	row := make([]string, len(columns))
	for i, name := range columns {
		if v, ok := cells[name]; !ok {
			return fmt.Errorf("missing column %s", name)
		} else if v != nil {
			row[i] = fmt.Sprint(v)
		}
	}
	writeCSV(b, row)
	return nil
}

// Aggregate and page in the same database snapshot. Buffer bounded exports
// before writing headers so a timeout or overflow never yields a partial CSV.
func (s *service) read(ctx context.Context, f filter) ([]byte, error) {
	now := time.Now().UTC()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	args := []any{f.project, f.organization, now, s.maxAgeHours}
	if !f.coverage {
		args = append(args, f.severity, f.limit, f.offset)
	}
	rows, err := tx.QueryContext(ctx, query(f), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := report{
		GeneratedAt: now, Organization: f.organization, MaxAgeHours: s.maxAgeHours, Organizations: s.organizations,
		Projects: []project{}, Findings: []json.RawMessage{}, Limit: f.limit, Offset: f.offset,
	}
	var csv bytes.Buffer
	columns := findingColumns
	if f.export {
		if f.coverage {
			columns = coverageColumns
		}
		writeCSV(&csv, columns)
	}
	count, size := 0, 0
	for rows.Next() {
		var kind string
		var raw []byte
		if err = rows.Scan(&kind, &raw); err != nil {
			return nil, err
		}
		size += len(raw)
		if kind == "overflow" || raw == nil || size > maxBytes {
			return nil, tooLarge
		}
		switch {
		case f.export:
			count++
			if count > exportLimit {
				return nil, tooLarge
			}
			if err = exportRow(&csv, columns, raw); err != nil {
				return nil, err
			}
			if csv.Len() > maxBytes {
				return nil, tooLarge
			}
		case kind == "project":
			var p project
			if err = json.Unmarshal(raw, &p); err != nil {
				return nil, err
			}
			out.Projects = append(out.Projects, p)
			out.Summary.add(p)
		case kind == "finding":
			out.Findings = append(out.Findings, raw)
		default:
			return nil, fmt.Errorf("unknown report row %q", kind)
		}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	if f.export {
		return csv.Bytes(), nil
	}
	totals := out.Summary
	if f.severity == "" {
		out.Total = totals.Critical + totals.High + totals.Medium + totals.Low + totals.Unknown + totals.None
	} else {
		out.Total = map[string]int{"critical": totals.Critical, "high": totals.High, "medium": totals.Medium, "low": totals.Low, "unknown": totals.Unknown, "none": totals.None}[f.severity]
	}
	body, err := json.Marshal(out)
	if len(body) > maxBytes {
		return nil, tooLarge
	}
	return body, err
}
