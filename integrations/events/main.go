package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

type Config struct {
	QueueMiB     uint64        `json:"queue_mib"`
	Destinations []Destination `json:"destinations"`
}

type Destination struct {
	QueueMiB     uint64   `json:"queue_mib,omitempty"`
	Name         string   `json:"name"`
	Source       string   `json:"source"`
	ProjectIDs   []int64  `json:"project_ids"`
	Kind         string   `json:"kind"`
	Types        []string `json:"types"`
	Projects     []string `json:"projects"`
	Repositories []string `json:"repositories"`
	HTTPConfig
	BrokerConfig
}

type event struct {
	Type    string `json:"type"`
	OccurAt int64  `json:"occur_at"`
	Data    struct {
		Resources []struct {
			Digest string `json:"digest"`
			Tag    string `json:"tag"`
		} `json:"resources"`
		Repository struct {
			Project  string `json:"namespace"`
			FullName string `json:"repo_full_name"`
		} `json:"repository"`
	} `json:"event_data"`
}

func allowed(list []string, value string) bool {
	return len(list) == 0 || slices.Contains(list, value)
}
func (d Destination) matches(e event) bool {
	return d.Source != "audit" && allowed(d.Types, e.Type) && allowed(d.Projects, e.Data.Repository.Project) && allowed(d.Repositories, e.Data.Repository.FullName)
}

func loadConfig(data []byte) (Config, error) {
	var c Config
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&c) != nil || decoder.Decode(new(any)) != io.EOF {
		return c, errors.New("expected a single configuration object with recognized fields")
	}
	if c.QueueMiB == 0 {
		c.QueueMiB = 256
	}
	if c.QueueMiB > 65536 || len(c.Destinations) == 0 || len(c.Destinations) > 32 {
		return c, errors.New("configure 1–32 destinations and no more than 65536 MiB of queue")
	}
	validName := regexp.MustCompile("^[a-zA-Z][a-zA-Z0-9_-]{0,62}$")
	names := map[string]bool{}
	snsSources := make(map[string]bool)
	for _, d := range c.Destinations {
		if d.Kind == "sns" {
			audit := d.Source == "audit"
			if previous, exists := snsSources[d.SNSTopicARN]; exists && previous != audit {
				return c, errors.New("use separate SNS topics for audit and webhook sources")
			}
			snsSources[d.SNSTopicARN] = audit
		}
		if !validName.MatchString(d.Name) || names[d.Name] {
			return c, errors.New("invalid or duplicate destination name")
		}
		names[d.Name] = true
		if err := d.validateSource(); err != nil {
			return c, fmt.Errorf("source for %s: %w", d.Name, err)
		}
		for _, filters := range [][]string{d.Types, d.Projects, d.Repositories} {
			for _, v := range filters {
				if v == "" || strings.TrimSpace(v) != v {
					return c, fmt.Errorf("invalid filter for %s", d.Name)
				}
			}
		}
	}
	routes, err := planRoutes(c.QueueMiB<<20, c.Destinations)
	if err != nil {
		return c, err
	}
	// Never make a valid ingress request permanently retry due to a queue
	// that is too small even when empty. A projected audit row occupies less
	// than 1 KiB, including the retry counter and key.
	for _, route := range routes {
		minimum := uint64(maxBody + 17)
		if route.audit {
			minimum = 64 << 10
		}
		if route.limit < minimum {
			return c, fmt.Errorf("destination %s needs a reservation of at least %d bytes for one full request", route.name, minimum)
		}
	}
	return c, nil
}

const maxBody = 900 << 10

func bearer(token string) func(http.ResponseWriter, *http.Request) bool {
	want := sha256.Sum256([]byte("Bearer " + token))
	return func(w http.ResponseWriter, r *http.Request) bool {
		actual := sha256.Sum256([]byte(r.Header.Get("Authorization")))
		if len(r.Header.Values("Authorization")) != 1 || subtle.ConstantTimeCompare(actual[:], want[:]) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return false
		}
		return true
	}
}

func handler(token, auditToken string, destinations []Destination, q *queue) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	if auditToken != "" {
		mux.HandleFunc("POST /v1/logs", auditHandler(auditToken, destinations, q))
		mux.HandleFunc("GET /status/audit", q.status(auditToken, true))
	}
	authorized := bearer(token)
	mux.HandleFunc("GET /status/webhook", q.status(token, false))
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		if !authorized(w, r) {
			return
		}
		count, err := q.pendingBytes()
		if err != nil {
			http.Error(w, "queue unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]uint64{"queued_bytes": count, "limit_bytes": q.limit})
	})
	mux.HandleFunc("POST /events", func(w http.ResponseWriter, r *http.Request) {
		if !authorized(w, r) {
			return
		}
		m, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || m != "application/json" {
			http.Error(w, "use Harbor Default JSON", http.StatusUnsupportedMediaType)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err != nil {
			http.Error(w, "failed to read body, limit 900 KiB", http.StatusRequestEntityTooLarge)
			return
		}
		var e event
		if json.Unmarshal(body, &e) != nil || e.Type == "" || e.OccurAt <= 0 || e.OccurAt > 1<<62-1 {
			http.Error(w, "invalid Harbor event", http.StatusBadRequest)
			return
		}
		var names []string
		for _, d := range destinations {
			if d.matches(e) {
				// AWS rejects oversized or malformed SNS messages permanently.
				// Refuse the whole fan-out before committing any copies.
				if d.Kind == "sns" {
					if len(body) > d.snsBodyLimit() {
						http.Error(w, "event exceeds SNS topic limit", http.StatusRequestEntityTooLarge)
						return
					}
					if !utf8.Valid(body) {
						http.Error(w, "SNS requires UTF-8", http.StatusBadRequest)
						return
					}
				}
				names = append(names, d.queueName())
			}
		}
		if len(names) == 0 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if err := q.enqueue(names, body, time.Now()); err != nil {
			log.Print("queue full or unavailable")
			w.Header().Set("Retry-After", "30")
			http.Error(w, "queue unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	})
	return mux
}

func serve(ctx context.Context, addr, dbPath, cert, key string, c Config, token string) error {
	if len(token) < 32 || strings.ContainsAny(token, " \t\r\n") {
		return errors.New("set HARBOR_WEBHOOK_TOKEN to a random token of at least 32 characters")
	}
	auditToken, err := auditCredential(c, token, addr, cert != "")
	if err != nil {
		return err
	}
	if (cert == "") != (key == "") {
		return errors.New("provide both TLS certificate and key")
	}
	var names []string
	var senders []Sender
	defer func() {
		for _, s := range senders {
			s.Close()
		}
	}()
	for _, d := range c.Destinations {
		s, err := newSender(ctx, d)
		if err != nil {
			return fmt.Errorf("cannot initialize %s, check settings and credentials", d.Name)
		}
		names = append(names, d.queueName())
		senders = append(senders, s)
	}
	q, err := openQueue(dbPath, c.QueueMiB<<20, c.Destinations)
	if err != nil {
		return err
	}
	defer q.db.Close()
	runCtx, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Go(func() { q.run(runCtx, name, senders[i]) })
	}
	server := &http.Server{Addr: addr, Handler: handler(token, auditToken, c.Destinations, q),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384}
	done := make(chan error, 1)
	go func() {
		if cert != "" {
			done <- server.ListenAndServeTLS(cert, key)
			return
		}
		done <- server.ListenAndServe()
	}()
	select {
	case err = <-done:
	case <-ctx.Done():
		timeout, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		err = server.Shutdown(timeout)
		cancel()
	}
	stop()
	wg.Wait()
	return err
}

func main() {
	path := flag.String("config", "config.json", "destination configuration")
	dbPath := flag.String("db", "events.db", "durable queue path")
	addr := flag.String("listen", "127.0.0.1:8080", "HTTP listener behind TLS termination")
	cert := flag.String("tls-cert", "", "server certificate PEM")
	key := flag.String("tls-key", "", "server private key PEM")
	flag.Parse()
	data, err := os.ReadFile(*path)
	if err != nil {
		log.Fatal(err)
	}
	c, err := loadConfig(data)
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err = serve(ctx, *addr, *dbPath, *cert, *key, c, os.Getenv("HARBOR_WEBHOOK_TOKEN")); err != nil {
		log.Fatal(err)
	}
}
