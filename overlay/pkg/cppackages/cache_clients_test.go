// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/stretchr/testify/require"
)

// The client fixture exercises the same cache handler against a TLS upstream
// and a separate TLS OCI registry. The loopback client side omits Harbor auth,
// which is exercised in the gateway tests.
func cacheTestServer(t *testing.T, format string, origin http.Handler) (string, func()) {
	t.Helper()
	source := httptest.NewTLSServer(origin)
	t.Cleanup(source.Close)
	store := cacheTestStore(t)
	repo := repository{Format: format, Project: "demo", ID: 7, Storage: "harbor", Upstream: &upstream{URL: source.URL + "/"}}
	require.NoError(t, repo.configureCache())
	var mu sync.Mutex
	lock := func(context.Context, string) (func(), error) {
		mu.Lock()
		return mu.Unlock, nil
	}
	p := prefix + format + "/demo/"
	gateway := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, ok := strings.CutPrefix(r.URL.Path, p)
		if !ok || !repo.validCachePath(name) || r.URL.RawQuery != "" || r.Method != "GET" && r.Method != "HEAD" {
			http.NotFound(w, r)
			return
		}
		repo.serveCache(w, r, name, store, lock, source.Client().Transport)
	}))
	repo.URL = "http://" + gateway.Listener.Addr().String() + "/"
	gateway.Start()
	t.Cleanup(gateway.Close)
	return repo.root(), source.Close
}

func cacheTestStore(t *testing.T) nativeStore {
	client := registryFixture(t, registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	return nativeStore{registry: client, repo: testOCIRepo}
}
