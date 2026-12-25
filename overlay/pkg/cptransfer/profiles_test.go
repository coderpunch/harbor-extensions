// SPDX-License-Identifier: Apache-2.0

package cptransfer

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/jobservice/job"
	"github.com/goharbor/harbor/src/jobservice/period"
)

const selection = `{"licenses":["mit"],"files":[{"object":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","path":"model.safetensors","size":17}],"digest":"sha256:5031249a8a0f3cd2fffeded003f1120696aa18a9b08a9a91e5fa2301d099630c"}`

const model = `{"name":"demo","kind":"model-sync","config":{
    "model":"org/demo","revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "destination":"harbor.example.org/models/demo","include":["*.safetensors"],
    "approved_manifest":` + selection + `,
    "allow_licenses":["mit"],"robot_file":"/missing/robot.json"}}`

const archive = `{"name":"archive","kind":"sftp","config":{
    "direction":"export","repository":"harbor.example.org/platform/api","tag":"release",
    "robot_file":"/missing/robot.json","sftp_address":"backup.example.org:22","sftp_user":"archive",
    "sftp_key_file":"/missing/id_ed25519","sftp_host_key":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "directory":"/archives/api"}}`

const bundle = `{"profiles":[` + model + `,` + archive + `]}`

// Migration requires a new model approval. Existing periodic SFTP jobs keep their hash.
const modelHash = "9307c6d1f3b20f3917d16a782de26d8aa753529c008debf3a40bbb07feff1779"
const archiveHash = "dac3a58d94e2420775d57e42f77f6bb1918f1326f6983530266c26efb972a31a"

func configure(t *testing.T, data string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "transfers.json")
	require.NoError(t, os.WriteFile(path, []byte(data), 0600))
	t.Setenv(configEnv, path)
}

func TestListProfiles(t *testing.T) {
	ctx := t.Context()
	t.Setenv(configEnv, "")
	_, err := List(ctx)
	require.ErrorIs(t, err, errDisabled)
	configure(t, bundle)
	got, err := List(ctx)
	require.NoError(t, err)
	b, err := json.Marshal(got)
	require.NoError(t, err)
	require.JSONEq(t, `[
		{"name":"demo","kind":"model-sync","profileFingerprint":"`+modelHash+`",
		 "preview":{"manifest":`+selection+`,"source":"org/demo","revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		 "destination":"harbor.example.org/models/demo:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},
		{"name":"archive","kind":"sftp","profileFingerprint":"`+archiveHash+`",
		 "preview":{"source":"harbor.example.org/platform/api:release","destination":"SFTP archive"}}
	]`, string(b))
	t.Setenv(configEnv, "testdata/profiles.json")
	got, err = List(ctx)
	require.NoError(t, err)
	require.Len(t, got, 3)
	require.Equal(t, &Preview{Source: "SFTP archive", Revision: "sha256:" + strings.Repeat("a", 64),
		Destination: "harbor.example.org/recovery/api:release"}, got[1].Preview)
	b, err = json.Marshal(got)
	require.NoError(t, err)
	for _, private := range []string{"/run/secrets", "backup.example.org", "/archives", "sftp_user", "SHA256:", "hf_token_file"} {
		require.NotContains(t, string(b), private)
	}
}

func TestRejectBrokenProfileBundle(t *testing.T) {
	for _, bad := range []string{
		`{}`, `{"profiles":null}`, `{"profiles":[],"profiles":[]}`, `{"profiles":[],"other":1}`,
		bundle + "{}", strings.Repeat(" ", 1<<20) + bundle,
		strings.Replace(bundle, "archive", "demo", 1),
		strings.Replace(bundle, "demo", "../demo", 1),
		strings.Replace(bundle, "model-sync", "webhook", 1),
		strings.Replace(bundle, `"kind":`, `"preview":{},"kind":`, 1),
		strings.Replace(bundle, `"kind":`, `"profileFingerprint":"override","kind":`, 1),
		strings.Replace(bundle, "export", "import", 1),
		strings.Replace(bundle, "robot_file", "password", 1),
		strings.Replace(bundle, "/missing/robot.json", "relative", 1),
	} {
		configure(t, bad)
		_, err := List(t.Context())
		require.ErrorIs(t, err, errConfig)
		require.NotContains(t, err.Error(), "/missing")
	}
}

type transferContext struct {
	job.Context
	ctx  context.Context
	stop atomic.Bool
}

func (j *transferContext) SystemContext() context.Context   { return j.ctx }
func (j *transferContext) OPCommand() (job.OPCommand, bool) { return job.StopCommand, j.stop.Load() }

func TestWorkerProfileBinding(t *testing.T) {
	configure(t, bundle)
	w := &Job{}
	require.False(t, w.ShouldRetry())
	require.Equal(t, uint(1), w.MaxCurrency())
	for _, name := range []string{"demo", "archive"} {
		p, err := lookup(name)
		require.NoError(t, err)
		params := job.Parameters{"profile": name, "fingerprint": p.fingerprint()}
		require.NoError(t, w.Validate(params))
		params["url"] = "override"
		require.Error(t, w.Validate(params))
		delete(params, "url")
		params[period.PeriodicExecutionMark] = "1337"
		require.Error(t, w.Validate(params))
		j := &transferContext{ctx: t.Context()}
		j.stop.Store(true)
		require.NoError(t, w.Run(j, params))
		j.stop.Store(false)
		// Missing credential files prevent any network access for both adapters.
		require.EqualError(t, w.Run(j, params), "transfer failed")
		params[period.PeriodicExecutionMark] = "invalid"
		require.ErrorIs(t, w.Run(j, params), ErrChanged)
		delete(params, period.PeriodicExecutionMark)
		configure(t, strings.ReplaceAll(bundle, "/missing/", "/changed/"))
		require.ErrorIs(t, w.Run(j, params), ErrChanged)
		configure(t, bundle)
	}
}

func TestRunningJobStop(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	j := &transferContext{ctx: ctx}
	require.NoError(t, runUntilStopped(j, time.Millisecond, func(ctx context.Context) error {
		j.stop.Store(true)
		<-ctx.Done()
		return ctx.Err()
	}))
	require.NoError(t, ctx.Err())
	j.stop.Store(false)
	require.EqualError(t, runUntilStopped(j, time.Second, func(context.Context) error {
		return errors.New("sensitive upstream error")
	}), "transfer failed")
	cancel()
	require.ErrorIs(t, runUntilStopped(j, time.Second, nil), context.Canceled)
}
