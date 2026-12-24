package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"log"
	"time"

	bolt "go.etcd.io/bbolt"
)

type Sender interface {
	Send(ctx context.Context, eventID string, body []byte) error
	Close()
}

var errFull = errors.New("queue capacity reached")

// Each destination has an ordered bucket keyed by due time and local sequence.
// Queue byte accounting includes one copy per subscriber, excluding bbolt pages.
type queue struct {
	db    *bolt.DB
	limit uint64
}

func openQueue(path string, limit uint64, names []string) (*queue, error) {
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists([]byte("_bytes")); err != nil {
			return err
		}
		active := map[string]bool{"_bytes": true}
		for _, name := range names {
			active[name] = true
			if _, err := tx.CreateBucketIfNotExists([]byte(name)); err != nil {
				return err
			}
		}
		return tx.ForEach(func(name []byte, b *bolt.Bucket) error {
			if k, _ := b.Cursor().First(); k != nil && !active[string(name)] {
				return errors.New("drain pending deliveries before removing a destination")
			}
			return nil
		})
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return &queue{db, limit}, nil
}

func (q *queue) pendingBytes() (uint64, error) {
	var pending uint64
	err := q.db.View(func(tx *bolt.Tx) error {
		pending = tx.Bucket([]byte("_bytes")).Sequence()
		return nil
	})
	return pending, err
}

func put(b *bolt.Bucket, at time.Time, value []byte) error {
	n, err := b.NextSequence()
	if err != nil {
		return err
	}
	key := binary.BigEndian.AppendUint64(nil, uint64(at.UnixMilli()))
	key = binary.BigEndian.AppendUint64(key, n)
	return b.Put(key, value)
}

// A single synchronous commit covers all destinations before Harbor receives 202.
func (q *queue) enqueue(names []string, body []byte, at time.Time) error {
	if len(names) == 0 {
		return nil
	}
	return q.enqueueBatch([]delivery{{names, body}}, at)
}

type delivery struct {
	names []string
	body  []byte
}

// A retry of a full OTLP batch must never duplicate a partially stored prefix.
func (q *queue) enqueueBatch(batch []delivery, at time.Time) error {
	if len(batch) == 0 {
		return nil
	}
	return q.db.Update(func(tx *bolt.Tx) error {
		total := tx.Bucket([]byte("_bytes"))
		size := total.Sequence()
		for _, item := range batch {
			size += uint64(len(item.names) * (len(item.body) + 17))
			if size > q.limit {
				return errFull
			}
			value := append([]byte{0}, item.body...)
			for _, name := range item.names {
				if err := put(tx.Bucket([]byte(name)), at, value); err != nil {
					return err
				}
			}
		}
		return total.SetSequence(size)
	})
}

// Exactly one consumer per bucket. Release the read transaction before any I/O.
// Failure moves only this delivery to the backoff schedule; later events proceed.
func (q *queue) deliver(ctx context.Context, name string, s Sender, now time.Time) (bool, error) {
	var key, value []byte
	err := q.db.View(func(tx *bolt.Tx) error {
		k, v := tx.Bucket([]byte(name)).Cursor().First()
		if k != nil && binary.BigEndian.Uint64(k) <= uint64(now.UnixMilli()) {
			key, value = bytes.Clone(k), bytes.Clone(v)
		}
		return nil
	})
	if err != nil || key == nil {
		return false, err
	}
	digest := sha256.Sum256(value[1:])
	id := hex.EncodeToString(digest[:])
	attempt, cancel := context.WithTimeout(ctx, 20*time.Second)
	failed := s.Send(attempt, id, value[1:]) != nil
	cancel()
	if failed && ctx.Err() != nil {
		return false, nil
	}
	delay := min(time.Second<<min(value[0], 9), 5*time.Minute)
	if failed {
		// Avoid logging URL credentials, broker diagnostics or payloads.
		log.Printf("destination=%s event=%s delivery failed, retry in %s", name, id, delay)
	}
	err = q.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(name))
		if err := b.Delete(key); err != nil {
			return err
		}
		if failed {
			if value[0] < 9 {
				value[0]++
			}
			return put(b, time.Now().Add(delay), value)
		}
		total := tx.Bucket([]byte("_bytes"))
		return total.SetSequence(total.Sequence() - uint64(len(key)+len(value)))
	})
	return true, err
}

func (q *queue) run(ctx context.Context, name string, s Sender) {

	for ctx.Err() == nil {
		ok, err := q.deliver(ctx, name, s, time.Now())
		if err != nil {
			log.Printf("destination=%s queue transaction failed", name)
		}
		if ok && err == nil {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
}
