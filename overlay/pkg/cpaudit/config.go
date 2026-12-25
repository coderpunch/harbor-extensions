// SPDX-License-Identifier: Apache-2.0

// Package cpaudit augments Harbor's own resolved audit events. Neither HTTP
// bodies nor raw audit payloads belong in the export queue.
package cpaudit

import (
	"errors"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/goharbor/harbor/src/pkg/auditext/model"
	strict "sigs.k8s.io/json"
)

var active *exporter

type config struct {
	Durable      bool     `json:"durable_otlp"`
	Pseudonymize bool     `json:"pseudonymize"`
	BaseURL      string   `json:"otlp_base_url"`
	Enrich       bool     `json:"enrich_description"`
	JSON         bool     `json:"json_stdout"`
	Endpoint     string   `json:"otlp_endpoint"`
	AuthFile     string   `json:"authorization_file"`
	Events       []string `json:"events"`
	Proxies      []string `json:"trusted_proxies"`
}

func init() {
	path, ok := os.LookupEnv("HARBOR_AUDIT_EXPORT_CONFIG")
	if !ok {
		return
	}
	e, err := load(path)
	if err != nil {
		log.Fatal("invalid Harbor audit export configuration: ", err)
	}
	active = e
	if e.cfg.Durable || e.otlp != nil || e.stdout != nil {
		e.registerMetrics()
		go e.reportLosses()
		if e.otlp != nil {
			go e.runOTLP()
		}
		if e.stdout != nil {
			go e.runJSON()
		}
	}
}

func read(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("file unavailable")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("unreadable or oversized file")
	}
	return data, nil
}

func load(path string) (*exporter, error) {
	data, err := read(path, 65536)
	if err != nil {
		return nil, err
	}
	var c config
	problems, err := strict.UnmarshalStrict(data, &c)
	if err != nil || len(problems) > 0 || (!c.JSON && !c.Enrich && c.Endpoint == "" && c.BaseURL == "") {
		return nil, errors.New("expected strict JSON with at least one output")
	}
	// Harbor 2.16 defines GDPR_AUDIT_LOGS as a non-editable environment
	// setting. Never let the extension override that setting to false.
	if env, ok := os.LookupEnv("GDPR_AUDIT_LOGS"); ok {
		masked, err := strconv.ParseBool(env)
		if err != nil {
			return nil, errors.New("invalid GDPR_AUDIT_LOGS setting")
		}
		c.Pseudonymize = c.Pseudonymize || masked
	}
	if c.BaseURL != "" {
		if c.Endpoint != "" {
			return nil, errors.New("configure one OTLP destination")
		}
		c.Endpoint = strings.TrimRight(c.BaseURL, "/") + "/v1/logs"
	}
	if c.Durable && (c.Endpoint == "" || !c.Pseudonymize) {
		return nil, errors.New("durable_otlp requires an OTLP endpoint and pseudonymization")
	}
	e := &exporter{cfg: c}
	if c.JSON {
		e.jsonQueue = make(chan record, 1024)
		e.stdout = os.Stdout
	}
	for _, event := range c.Events {
		if c.Durable && (event == "update_feature" || event == "update_organization") {
			continue
		}
		if !slices.Contains(model.EventTypes, event) && event != "create_tag" && event != "delete_tag" {
			return nil, errors.New("unsupported audit event")
		}
	}
	for _, raw := range c.Proxies {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || prefix.Bits() == 0 || prefix != prefix.Masked() || prefix.Addr().Is4In6() {
			return nil, errors.New("expected a canonical trusted proxy CIDR")
		}
		e.trusted = append(e.trusted, prefix)
	}
	if c.Endpoint != "" {
		u, err := url.Parse(c.Endpoint)
		if err != nil || strings.Contains(c.Endpoint, "#") || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return nil, errors.New("OTLP requires an HTTPS endpoint without credentials, query or fragment")
		}
		if !c.Durable {
			e.otlp = make(chan record, 1024)
		}
		e.client = &http.Client{Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	if c.AuthFile != "" {
		token, err := read(c.AuthFile, 4096)
		scheme, value, ok := strings.Cut(strings.TrimSpace(string(token)), " ")
		if err != nil || c.Endpoint == "" || !ok || (scheme != "Basic" && scheme != "Bearer") || value == "" ||
			strings.IndexFunc(value, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
			return nil, errors.New("expected a Basic or Bearer credential file for OTLP")
		}
		e.auth = scheme + " " + value
	}
	return e, nil
}
