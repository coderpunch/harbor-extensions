package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	common "go.opentelemetry.io/proto/otlp/common/v1"
	logs "go.opentelemetry.io/proto/otlp/logs/v1"
	"google.golang.org/protobuf/proto"
)

// Match Harbor, tag events and journaled administration changes. No free
// text from an event name, log body or arbitrary attribute reaches the queue.
var auditTypes = []string{
	"create_artifact", "delete_artifact", "pull_artifact", "create_project",
	"delete_project", "delete_repository", "login_user", "logout_user",
	"create_user", "delete_user", "update_user", "create_robot", "delete_robot",
	"update_configuration", "create_member", "delete_member", "update_member",
	"update_project", "create_role", "delete_role", "update_role", "create_tag", "delete_tag",
	"update_feature", "update_organization",
}

func (d Destination) validateSource() error {
	switch d.Source {
	case "", "webhook":
		if d.ProjectIDs != nil {
			return errors.New("project_ids requires the audit source")
		}
	case "audit":
		if d.Projects != nil || d.Repositories != nil || d.ArtifactIndex != "" {
			return errors.New("audit events support types and project_ids only, without artifact indexing")
		}
		for _, typ := range d.Types {
			if !slices.Contains(auditTypes, typ) {
				return errors.New("unknown audit type")
			}
		}
		for _, id := range d.ProjectIDs {
			if id <= 0 {
				return errors.New("expected positive project IDs")
			}
		}
	default:
		return errors.New("expected webhook or audit")
	}
	return nil
}

func auditCredential(c Config, token, addr string, tls bool) (string, error) {
	for _, d := range c.Destinations {
		if d.Source == "audit" {
			if !tls {
				listen, err := netip.ParseAddrPort(addr)
				if err != nil || !listen.Addr().IsLoopback() {
					return "", errors.New("use TLS or a loopback listener for audit ingestion")
				}
			}
			v := os.Getenv("HARBOR_AUDIT_TOKEN")
			if v == token || len(v) < 32 || len(v) > 4089 || strings.IndexFunc(v, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
				return "", errors.New("set HARBOR_AUDIT_TOKEN to an independent printable token of at least 32 characters")
			}
			return v, nil
		}
	}
	return "", nil
}

// No user-specified destination name can begin with an underscore. Reusing
// a name after changing source cannot accidentally drain the old contents.
func (d Destination) queueName() string {
	if d.Source == "audit" {
		return "_audit_" + d.Name
	}
	return d.Name
}

type auditEvent struct {
	Source     string `json:"source"`
	Type       string `json:"type"`
	OccurAt    int64  `json:"occur_at"`
	Nanos      uint64 `json:"time_unix_nano,string"`
	Observed   uint64 `json:"observed_time_unix_nano,string"`
	ProjectID  int64  `json:"project_id"`
	Successful bool   `json:"successful"`
	UserHash   string `json:"user_hash,omitempty"`
	StreamID   string `json:"stream_id,omitempty"`
	Sequence   int64  `json:"sequence,string,omitempty"`
	SourceID   int64  `json:"source_id,string,omitempty"`
	Action     string `json:"action,omitempty"`
	ScopeHash  string `json:"scope_hash,omitempty"`
}

var auditHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

var auditStream = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Only the journal emits extension revisions. Preserve its stable identifiers
// for consumer reconciliation without forwarding arbitrary OTLP attributes.
func (a *auditEvent) projectJournal(attrs map[string]*common.AnyValue) bool {
	stream := attrs["harbor.audit.stream_id"]
	sequence := attrs["harbor.audit.sequence"]
	source := attrs["harbor.audit.source_id"]
	action := attrs["harbor.audit.action"]
	scope := attrs["harbor.audit.scope_hash"]
	admin := a.Type == "update_feature" || a.Type == "update_organization"
	if stream == nil && sequence == nil && source == nil {
		return !admin && action == nil && scope == nil
	}
	a.StreamID = stream.GetStringValue()
	a.Sequence = sequence.GetIntValue()
	a.SourceID = source.GetIntValue()
	if !auditStream.MatchString(a.StreamID) || a.Sequence <= 0 || a.SourceID <= 0 {
		return false
	}
	if !admin {
		return action == nil && scope == nil
	}
	a.Action = action.GetStringValue()
	a.ScopeHash = scope.GetStringValue()
	if a.ProjectID != 0 || !a.Successful || !auditHash.MatchString(a.ScopeHash) {
		return false
	}
	if a.Type == "update_organization" {
		return a.Action == "save" || a.Action == "delete"
	}
	switch a.Action {
	case "toggle", "route", "refresh", "theme", "resetRoutes", "links", "bindings", "run", "schedule", "cancel", "stop", "repair":
		return true
	}
	return false
}

func auditAttrs(list []*common.KeyValue) map[string]*common.AnyValue {
	if len(list) > 32 {
		return nil
	}
	m := make(map[string]*common.AnyValue, len(list))
	for _, kv := range list {
		if kv.GetKey() == "" || kv.GetValue() == nil || m[kv.Key] != nil {
			return nil
		}
		m[kv.Key] = kv.Value
	}
	return m
}

func projectAudit(r *logs.LogRecord) (auditEvent, bool) {
	if r == nil || !slices.Contains(auditTypes, r.EventName) || r.Body.GetStringValue() != r.EventName ||
		r.TimeUnixNano == 0 || r.TimeUnixNano > math.MaxInt64 || r.ObservedTimeUnixNano == 0 || r.ObservedTimeUnixNano > math.MaxInt64 {
		return auditEvent{}, false
	}
	attrs := auditAttrs(r.Attributes)
	project, okID := attrs["harbor.project.id"].GetValue().(*common.AnyValue_IntValue)
	success, okStatus := attrs["harbor.success"].GetValue().(*common.AnyValue_BoolValue)
	if !okID || !okStatus || attrs["harbor.audit.operation"].GetStringValue()+"_"+attrs["harbor.audit.resource.type"].GetStringValue() != r.EventName {
		return auditEvent{}, false
	}
	outcome := "failure"
	if success.BoolValue {
		outcome = "success"
	}
	if attrs["harbor.audit.outcome"].GetStringValue() != outcome {
		return auditEvent{}, false
	}
	a := auditEvent{
		Source: "audit", Type: r.EventName, OccurAt: int64(r.TimeUnixNano) / int64(time.Second),
		Nanos: r.TimeUnixNano, Observed: r.ObservedTimeUnixNano,
		ProjectID: project.IntValue, Successful: success.BoolValue,
	}
	if hash, ok := attrs["user.hash"]; ok {
		if !auditHash.MatchString(hash.GetStringValue()) || attrs["user.name"] != nil {
			return auditEvent{}, false
		}
		a.UserHash = hash.GetStringValue()
	}
	if !a.projectJournal(attrs) {
		return auditEvent{}, false
	}
	return a, true
}

// The only data field of an OTLP ExportLogsServiceRequest is field 1,
// repeated ResourceLogs. Decode with the matching LogsData protobuf to
// avoid pulling the gRPC server and gateway into an HTTP-only binary.
func auditBatch(body []byte, destinations []Destination) ([]delivery, error) {
	var data logs.LogsData
	decode := proto.UnmarshalOptions{RecursionLimit: 16, DiscardUnknown: true}
	if err := decode.Unmarshal(body, &data); err != nil || len(data.ResourceLogs) != 1 {
		return nil, errors.New("expected one audit resource")
	}
	resource := data.ResourceLogs[0]
	if auditAttrs(resource.GetResource().GetAttributes())["service.name"].GetStringValue() != "harbor-core" || len(resource.ScopeLogs) != 1 {
		return nil, errors.New("invalid audit producer")
	}
	scope := resource.ScopeLogs[0]
	if scope.GetScope().GetName() != "coderpunch.harbor.audit" || len(scope.LogRecords) == 0 || len(scope.LogRecords) > 64 {
		return nil, errors.New("expected one Core audit batch")
	}
	var batch []delivery
	for i, r := range scope.LogRecords {
		a, ok := projectAudit(r)
		if !ok {
			return nil, fmt.Errorf("invalid audit record %d", i)
		}
		var names []string
		for _, d := range destinations {
			if d.Source == "audit" && allowed(d.Types, a.Type) && (len(d.ProjectIDs) == 0 || slices.Contains(d.ProjectIDs, a.ProjectID)) {
				names = append(names, d.queueName())
			}
		}
		if len(names) > 0 {
			raw, err := json.Marshal(a)
			if err != nil {
				return nil, err
			}
			batch = append(batch, delivery{names, raw})
		}
	}
	return batch, nil
}

func auditHandler(token string, destinations []Destination, q *queue) http.HandlerFunc {
	authorized := bearer(token)
	// Limit concurrent decodes of authenticated but malformed messages.
	slots := make(chan struct{}, 2)
	return func(w http.ResponseWriter, r *http.Request) {
		if !authorized(w, r) {
			return
		}
		ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || ct != "application/x-protobuf" || r.Header.Get("Content-Encoding") != "" {
			http.Error(w, "use uncompressed OTLP protobuf", http.StatusUnsupportedMediaType)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.Header().Set("Retry-After", "2")
			http.Error(w, "audit endpoint busy", http.StatusTooManyRequests)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 512<<10))
		if err != nil {
			http.Error(w, "unable to read audit body, limit 512 KiB", http.StatusRequestEntityTooLarge)
			return
		}
		batch, err := auditBatch(body, destinations)
		if err != nil {
			http.Error(w, "invalid Core audit batch", http.StatusBadRequest)
			return
		}
		if err := q.enqueueBatch(batch, time.Now()); err != nil {
			w.Header().Set("Retry-After", "2")
			http.Error(w, "queue full or unavailable", http.StatusServiceUnavailable)
			return
		}
		// Empty protobuf ExportLogsServiceResponse signals full acceptance.
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
	}
}
