package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
)

type HTTPConfig struct {
	URL           string            `json:"url"`
	HeaderEnv     map[string]string `json:"header_env"`
	HMACEnv       string            `json:"hmac_env"`
	Index         string            `json:"index"`
	ArtifactIndex string            `json:"artifact_index"`
}

type httpSender struct {
	d       Destination
	headers http.Header
	key     []byte
	client  *http.Client
}

var validIndex = regexp.MustCompile("^[a-z0-9][a-z0-9._-]{0,254}$")
var validHeader = regexp.MustCompile("^[a-zA-Z0-9-]+$")

func newSender(ctx context.Context, d Destination) (Sender, error) {
	if !d.BrokerConfig.matchesKind(d.Kind) {
		return nil, errors.New("unexpected broker configuration")
	}
	switch d.Kind {
	case "kafka", "sqs", "sns", "pubsub":
		if d.URL != "" || d.HeaderEnv != nil || d.HMACEnv != "" || d.Index != "" || d.ArtifactIndex != "" {
			return nil, errors.New("unexpected HTTP configuration")
		}
		return newBroker(ctx, d)
	case "opensearch", "elasticsearch":
		if !validIndex.MatchString(d.Index) || (d.ArtifactIndex != "" && (!validIndex.MatchString(d.ArtifactIndex) || d.ArtifactIndex == d.Index)) {
			return nil, errors.New("invalid index names")
		}
	case "webhook", "splunk":
		if d.Index != "" || d.ArtifactIndex != "" {
			return nil, errors.New("unexpected index names")
		}
	default:
		return nil, errors.New("unknown destination")
	}
	u, err := url.Parse(d.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery {
		return nil, errors.New("require HTTPS without embedded credentials, fragment or query")
	}
	h := &httpSender{d: d, headers: make(http.Header), client: &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	for key, env := range d.HeaderEnv {
		value := os.Getenv(env)
		if !validHeader.MatchString(key) || value == "" || strings.ContainsAny(value, "\r\n") || h.headers.Get(key) != "" {
			return nil, errors.New("invalid or missing custom header")
		}
		switch http.CanonicalHeaderKey(key) {
		case "Host", "Content-Type", "Content-Length", "Transfer-Encoding", "Connection", "Idempotency-Key", "X-Harbor-Signature":
			return nil, errors.New("reserved HTTP header")
		}
		h.headers.Set(key, value)
	}
	if d.Kind == "splunk" && !strings.HasPrefix(h.headers.Get("Authorization"), "Splunk ") {
		return nil, errors.New("set Splunk HEC authorization")
	}
	if d.HMACEnv != "" {
		h.key = []byte(os.Getenv(d.HMACEnv))
		if d.Kind != "webhook" || len(h.key) < 32 {
			return nil, errors.New("require a webhook and a signing secret of at least 32 bytes")
		}
	}
	return h, nil
}

func (h *httpSender) Close() { h.client.CloseIdleConnections() }

func (h *httpSender) Send(ctx context.Context, id string, body []byte) error {
	if h.d.Kind == "webhook" {
		return h.request(ctx, http.MethodPost, h.d.URL, id, body, false)
	}
	var e event
	if err := json.Unmarshal(body, &e); err != nil {
		return err
	}
	if h.d.Kind == "splunk" {
		// The accepted route determines the class. Ignore sender-controlled JSON fields.
		sourcetype := "harbor:webhook"
		if h.d.Source == "audit" {
			sourcetype = "harbor:audit"
		}
		payload, err := json.Marshal(map[string]any{"event": json.RawMessage(body), "time": e.OccurAt, "sourcetype": sourcetype, "source": "harbor"})
		if err != nil {
			return err
		}
		return h.request(ctx, http.MethodPost, h.d.URL, id, payload, false)
	}
	base := strings.TrimSuffix(h.d.URL, "/")
	if err := h.request(ctx, http.MethodPut, base+"/"+h.d.Index+"/_doc/"+id, id, body, false); err != nil {
		return err
	}
	if h.d.ArtifactIndex == "" || (e.Type != "PUSH_ARTIFACT" && e.Type != "DELETE_ARTIFACT") {
		return nil
	}

	// Retain tombstones so a delayed push cannot resurrect a deleted artifact.
	// Harbor timestamps have second precision. A same-second delete wins.
	version := e.OccurAt * 2
	deleted := e.Type == "DELETE_ARTIFACT"
	if deleted {
		version++
	}
	repo := e.Data.Repository.FullName
	for _, resource := range e.Data.Resources {
		if repo == "" || resource.Digest == "" {
			continue
		}
		key := sha256.Sum256([]byte(repo + "\x00" + resource.Digest))
		endpoint := fmt.Sprintf("%s/%s/_doc/%x?version_type=external_gte&version=%d", base, h.d.ArtifactIndex, key, version)
		document, err := json.Marshal(map[string]any{
			"repository": repo, "project": e.Data.Repository.Project, "digest": resource.Digest,
			"last_tag": resource.Tag, "deleted": deleted, "occur_at": e.OccurAt, "event_id": id,
		})
		if err != nil {
			return err
		}
		if err = h.request(ctx, http.MethodPut, endpoint, id+"-"+hex.EncodeToString(key[:]), document, true); err != nil {
			return err
		}
	}
	return nil
}

func (h *httpSender) request(ctx context.Context, method, endpoint, id string, body []byte, versioned bool) error {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header = h.headers.Clone()
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", id)
	if len(h.key) > 0 {
		mac := hmac.New(sha256.New, h.key)
		mac.Write(body)
		req.Header.Set("X-Harbor-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	reader := io.LimitReader(resp.Body, 65536)
	if versioned && resp.StatusCode == http.StatusConflict {
		var reply struct {
			Error struct {
				Type string `json:"type"`
			} `json:"error"`
		}
		if json.NewDecoder(reader).Decode(&reply) == nil && reply.Error.Type == "version_conflict_engine_exception" {
			return nil
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP status %d", resp.StatusCode)
	}
	if h.d.Kind == "splunk" {
		var reply struct {
			Code *int `json:"code"`
		}
		if json.NewDecoder(reader).Decode(&reply) != nil || reply.Code == nil || *reply.Code != 0 {
			return errors.New("HEC rejected event")
		}
	}
	_, err = io.Copy(io.Discard, reader)
	return err
}
