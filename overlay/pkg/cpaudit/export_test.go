// SPDX-License-Identifier: Apache-2.0

package cpaudit

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	collector "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"

	"github.com/goharbor/harbor/src/pkg/auditext/model"
)

func file(t *testing.T, data string) string {
	t.Helper()
	path := t.TempDir() + "/config"
	require.NoError(t, os.WriteFile(path, []byte(data), 0600))
	return path
}

func TestConfig(t *testing.T) {
	for _, raw := range []string{
		`{}`,
		`{"json_stdout":true,"nope":false}`,
		`{"json_stdout":true,"json_stdout":false}`,
		`{"json_stdout":true,"events":["creat_user"]}`,
		`{"json_stdout":true,"trusted_proxies":["0.0.0.0/0"]}`,
		`{"json_stdout":true,"trusted_proxies":["10.1.2.3/8"]}`,
		`{"otlp_endpoint":"http://example.org/v1/logs"}`,
		`{"otlp_endpoint":"https://user:password@example.org/"}`,
		`{"otlp_endpoint":"https://example.org/?token=value"}`,
		fmt.Sprintf(`{"otlp_endpoint":"https://example.org/","authorization_file":%q}`, file(t, "Basic token\nInjected: header")),
	} {
		_, err := load(file(t, raw))
		require.Error(t, err)
	}
}

func TestClientMetadata(t *testing.T) {
	e, err := load(file(t, `{"enrich_description":true,"trusted_proxies":["10.42.1.2/32","10.42.1.3/32"]}`))
	require.NoError(t, err)
	require.Nil(t, e.jsonQueue)
	for _, tc := range []struct{ addr, xff, want string }{
		{"192.0.2.1:50", "203.0.113.1", "192.0.2.1"},
		{"[::ffff:10.42.1.2]:50", "203.0.113.1, 198.51.100.1, 10.42.1.3", "198.51.100.1"},
		{"10.42.1.2:50", "203.0.113.1, invalid", "10.42.1.2"},
		{"10.42.1.2:50", "2001:db8::5", "2001:db8::5"},
		{"broken", "203.0.113.1", ""},
	} {
		req := httptest.NewRequest("GET", "https://example.org/", nil)
		req.RemoteAddr = tc.addr
		req.Header.Set("X-Forwarded-For", tc.xff)
		require.Equal(t, tc.want, e.address(req))
	}
}

func TestCapture(t *testing.T) {
	e, err := load(file(t, `{"json_stdout":true,"enrich_description":true,"events":["pull_artifact"]}`))
	require.NoError(t, err)
	req := httptest.NewRequest("GET", "/v2/demo/app?token=confidential", nil)
	req.Header.Set("Authorization", "Bearer confidential")
	req.Header.Set("User-Agent", "docker/29")
	ctx := e.withClient(req)
	rec := &model.AuditLogExt{Operation: "create", ResourceType: "artifact",
		Resource: "demo/app:1", Username: "robot$demo+reader", ProjectID: 9, IsSuccessful: true,
		OperationDescription: "description", Payload: "confidential"}
	require.Same(t, rec, e.observe(ctx, rec))
	require.Empty(t, e.jsonQueue)
	rec.Operation = "pull"
	enriched := e.observe(ctx, rec)
	require.Equal(t, "description", rec.OperationDescription)
	require.Contains(t, enriched.OperationDescription, `"client_ip":"192.0.2.1"`)
	require.Contains(t, enriched.OperationDescription, `"user_agent":"docker/29"`)
	item := <-e.jsonQueue
	require.Equal(t, "pull_artifact", item.Event)
	require.Equal(t, "robot$demo+reader", item.Username)
	data, err := json.Marshal(item)
	require.NoError(t, err)
	require.Contains(t, string(data), `"user_agent":"docker/29"`)
	require.NotContains(t, string(data), "confidential")
	require.NotContains(t, string(data), "description")
	for _, agent := range []string{"Bearer confidential", "docker/1.0 token=confidential", "Basic confidential", "https://account:confidential@example.org"} {
		require.Equal(t, "[redacted]", clean(agent, 512))
	}
	rec.OperationDescription = strings.Repeat("x", 1024)
	require.Same(t, rec, e.observe(ctx, rec))
	e.jsonQueue = make(chan record, 1)
	e.observe(ctx, rec)
	e.observe(ctx, rec)
	require.Equal(t, uint64(1), e.jsonDrops.Load())
	require.Len(t, e.jsonQueue, 1)
}

func TestSend(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/v1/logs", http.StatusTemporaryRedirect)
			return
		case "/error":
			w.Header().Set("Retry-After", "180")
			w.WriteHeader(503)
			return
		case "/partial":
			b, _ := proto.Marshal(&collector.ExportLogsServiceResponse{
				PartialSuccess: &collector.ExportLogsPartialSuccess{RejectedLogRecords: 1},
			})
			_, _ = w.Write(b)
			return
		case "/oversize":
			_, _ = io.WriteString(w, strings.Repeat("x", 65537))
			return
		}
		if r.URL.Path != "/v1/logs" || r.Method != "POST" || r.Header.Get("Content-Type") != "application/x-protobuf" ||
			r.Header.Get("Authorization") != "Bearer local-test" {
			w.WriteHeader(400)
			return
		}
		data, err := io.ReadAll(r.Body)
		var payload collector.ExportLogsServiceRequest
		if err != nil || proto.Unmarshal(data, &payload) != nil || strings.Contains(string(data), "local-test") ||
			len(payload.ResourceLogs) != 1 || len(payload.ResourceLogs[0].ScopeLogs) != 1 {
			w.WriteHeader(400)
			return
		}
		logs := payload.ResourceLogs[0].ScopeLogs[0].LogRecords
		if len(logs) != 2 || logs[0].GetEventName() != "pull_artifact" || logs[0].GetTimeUnixNano() == 0 {
			w.WriteHeader(400)
			return
		}
		attrs := map[string]string{}
		for _, a := range logs[0].Attributes {
			attrs[a.Key] = a.Value.GetStringValue()
		}
		if attrs["client.address"] != "192.0.2.1" || attrs["user_agent.original"] != "docker/29" {
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(200)
	}))
	defer srv.Close()
	e, err := load(file(t, fmt.Sprintf(`{"otlp_endpoint":%q,"authorization_file":%q}`, srv.URL, file(t, "Bearer local-test\n"))))
	require.NoError(t, err)
	e.client.Transport = srv.Client().Transport
	batch := []record{{Time: time.Now(), Event: "pull_artifact", peer: peer{IP: "192.0.2.1", Agent: "docker/29"}}, {Time: time.Now(), Event: "login_user"}}
	for path, expected := range map[string]uint64{"/v1/logs": 0, "/error": 2, "/partial": 1, "/oversize": 2, "/redirect": 2} {
		e.cfg.Endpoint = srv.URL + path
		require.Equal(t, expected, e.send(batch), path)
	}
}
