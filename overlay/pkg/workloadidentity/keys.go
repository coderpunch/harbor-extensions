// SPDX-License-Identifier: Apache-2.0

package workloadidentity

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/time/rate"
)

// RemoteKeySet refreshes on a signature miss. Bound outbound traffic when
// invalid requests arrive and retire cached keys even without a miss.
type rotatingKeys struct {
	ctx   context.Context
	url   string
	mu    sync.Mutex
	until time.Time
	set   *oidc.RemoteKeySet
}

func newKeys(client *http.Client, url string) *rotatingKeys {
	transport := client.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	c := &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &keyTransport{transport, rate.NewLimiter(1, 4)},
	}
	return &rotatingKeys{ctx: oidc.ClientContext(context.Background(), c), url: url}
}

func (k *rotatingKeys) VerifySignature(ctx context.Context, token string) ([]byte, error) {
	k.mu.Lock()
	if time.Now().After(k.until) {
		k.set = oidc.NewRemoteKeySet(k.ctx, k.url)
		k.until = time.Now().Add(5 * time.Minute)
	}
	current := k.set
	k.mu.Unlock()
	return current.VerifySignature(ctx, token)
}

type keyTransport struct {
	http.RoundTripper
	limit *rate.Limiter
}

func (t *keyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !t.limit.Allow() {
		return nil, errors.New("JWKS refresh rate exceeded")
	}
	resp, err := t.RoundTripper.RoundTrip(req)
	if err == nil {
		resp.Body = http.MaxBytesReader(nil, resp.Body, 1<<20)
	}
	return resp, err
}
