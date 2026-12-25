package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	bolt "go.etcd.io/bbolt"
)

// The binding and counters live in the same bbolt transaction as the bucket
// they describe. A bucket can contain records for only one route at a time.
// A nonempty metadata bucket also prevents pre-binding software from opening
// the database and treating a changed receiver as the original destination.
const routeSchema = 1

var (
	bindings      = []byte("_routes")
	byteCount     = []byte("_bytes")
	errAccounting = errors.New("inconsistent queue accounting, restore a verified queue backup")
)

type route struct {
	name     string
	audit    bool
	identity string
	limit    uint64
}

type counters struct {
	Bytes     uint64 `json:"queued_bytes"`
	Pending   uint64 `json:"queued_records"`
	Accepted  uint64 `json:"accepted_total"`
	Delivered uint64 `json:"delivered_total"`
	Failures  uint64 `json:"failed_attempts_total"`
	Full      uint64 `json:"capacity_rejections_total"`
}

type binding struct {
	Identity string `json:"identity"`
	counters
}

func (b binding) save(tx *bolt.Tx, name string) error {
	encoded, err := json.Marshal(b)
	if err != nil {
		return err
	}
	return tx.Bucket(bindings).Put([]byte(name), encoded)
}

func loadBinding(tx *bolt.Tx, name string) (binding, error) {
	var b binding
	if json.Unmarshal(tx.Bucket(bindings).Get([]byte(name)), &b) != nil ||
		b.Identity == "" || b.Delivered > b.Accepted || b.Accepted-b.Delivered != b.Pending ||
		(b.Pending == 0) != (b.Bytes == 0) {
		return binding{}, errAccounting
	}
	return b, nil
}

func asSet[T int64 | string](in []T) []T {
	out := append([]T(nil), in...)
	slices.Sort(out)
	return slices.Compact(out)
}

// Fingerprint the entire route, including source, receiver, filters, and
// credential references. Credential values never enter the database.
// A budget adjustment or a different selector order does not reroute data.
func routeIdentity(d Destination) (string, error) {
	if d.Source == "" {
		d.Source = "webhook"
	}
	d.QueueMiB = 0
	d.Types = asSet(d.Types)
	d.Repositories = asSet(d.Repositories)
	d.Projects = asSet(d.Projects)
	d.ProjectIDs = asSet(d.ProjectIDs)
	data, err := json.Marshal(d)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:]), nil
}

// Reserve explicit shares first. No worker may borrow unused space from
// another destination, including when the other destination has no backlog.
func planRoutes(limit uint64, destinations []Destination) (map[string]route, error) {
	left, unspecified := limit, uint64(0)
	for _, d := range destinations {
		if d.QueueMiB > left>>20 {
			return nil, errors.New("destination queue_mib reservations exceed queue_mib")
		}
		left -= d.QueueMiB << 20
		if d.QueueMiB == 0 {
			unspecified++
		}
	}
	if left < unspecified || len(destinations) == 0 {
		return nil, errors.New("no queue capacity left for unallocated destinations")
	}
	routes := make(map[string]route, len(destinations))
	for _, d := range destinations {
		id, err := routeIdentity(d)
		if err != nil {
			return nil, err
		}
		bytes := d.QueueMiB << 20
		if bytes == 0 {
			bytes = left / unspecified
		}
		name := d.queueName()
		if _, exists := routes[name]; exists || d.Name == "" || d.Name[0] == '_' {
			return nil, errors.New("duplicate or reserved queue name")
		}
		routes[name] = route{d.Name, d.Source == "audit", id, bytes}
	}
	return routes, nil
}

func initializeQueue(tx *bolt.Tx, routes map[string]route) error {
	total, err := tx.CreateBucketIfNotExists(byteCount)
	if err != nil {
		return err
	}
	meta := tx.Bucket(bindings)
	legacy := meta == nil
	if legacy {
		meta, err = tx.CreateBucket(bindings)
		if err != nil {
			return err
		}
		if err = meta.SetSequence(routeSchema); err != nil {
			return err
		}
	} else if meta.Sequence() != routeSchema {
		return errors.New("unsupported queue schema")
	}

	// Pre-binding releases stored only the destination name. Do not guess
	// the original recipient of a legacy backlog, even if names coincide.
	var retired []string
	err = tx.ForEach(func(key []byte, b *bolt.Bucket) error {
		name := string(key)
		if name == string(bindings) || name == string(byteCount) {
			return nil
		}
		first, _ := b.Cursor().First()
		if first != nil && legacy {
			return errors.New("unbound legacy messages: drain with the original image and configuration before upgrading")
		}
		if _, ok := routes[name]; !ok {
			if first != nil {
				return errors.New("drain pending deliveries before removing a destination")
			}
			retired = append(retired, name)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, name := range retired {
		if err := tx.DeleteBucket([]byte(name)); err != nil {
			return err
		}
		if err := meta.Delete([]byte(name)); err != nil {
			return err
		}
	}

	var used uint64
	for name, r := range routes {
		b, err := tx.CreateBucketIfNotExists([]byte(name))
		if err != nil {
			return err
		}
		first, _ := b.Cursor().First()
		state := binding{Identity: r.identity}
		if meta.Get([]byte(name)) != nil {
			state, err = loadBinding(tx, name)
			if err != nil {
				return err
			}
		}
		if (first == nil) != (state.Pending == 0) {
			return errAccounting
		}
		if state.Identity != r.identity {
			if first != nil {
				return fmt.Errorf("destination %s changed, drain its queue with the original configuration first", r.name)
			}
			state = binding{Identity: r.identity}
		}
		if state.Bytes > r.limit {
			return fmt.Errorf("pending bytes exceed the new reservation for %s, increase queue_mib or drain first", r.name)
		}
		used += state.Bytes
		if err := state.save(tx, name); err != nil {
			return err
		}
	}
	if used != total.Sequence() {
		return errAccounting
	}
	return nil
}

type routeStatus struct {
	Limit uint64 `json:"limit_bytes"`
	counters
}

// Keep audit names and statistics off the webhook credential's endpoint.
func (q *queue) status(token string, audit bool) http.HandlerFunc {
	authorized := bearer(token)
	return func(w http.ResponseWriter, r *http.Request) {
		if !authorized(w, r) {
			return
		}
		report := map[string]routeStatus{}
		err := q.db.View(func(tx *bolt.Tx) error {
			for name, route := range q.routes {
				if route.audit != audit {
					continue
				}
				b, err := loadBinding(tx, name)
				if err != nil {
					return err
				}
				report[route.name] = routeStatus{route.limit, b.counters}
			}
			return nil
		})
		if err != nil {
			http.Error(w, "queue unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(report)
	}
}
