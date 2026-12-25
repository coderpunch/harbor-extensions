// SPDX-License-Identifier: Apache-2.0

package cpmodels

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Shared with the CLI and Portal checks. A slash is an ordinary character
// for both wildcard operators. Exclusions win even on nested paths.
func TestReviewedSelection(t *testing.T) {
	small, large := int64(2), int64(123)
	m := &Manifest{Licenses: []string{"mit"}, Files: []ManifestFile{
		{Object: "git:" + strings.Repeat("b", 40), Path: "config.json", Size: &small},
		{Object: "sha256:" + strings.Repeat("c", 64), Path: "weights/model.gguf", Size: &large},
	}, Digest: "sha256:c8121aff588d4939051c8074c2ad44c0670d94603f3b8ad7645e86e83141dd36"}
	p := profile{Model: "org/demo", Revision: fixtureCommit, Destination: "harbor.example.org/models/demo", Approved: m,
		Include: []string{"*.json", "weights?model.gguf"}, Exclude: []string{"nested/*"}, Licenses: []string{"mit"}, RobotFile: "/missing/robot"}
	raw, err := json.Marshal(p)
	require.NoError(t, err)
	require.NoError(t, Validate(raw))
	require.True(t, matches(p.Include, "weights/model.gguf"))
	require.True(t, matches(p.Include, "nested/path/config.json"))
	require.True(t, matches(p.Exclude, "nested/path/config.json"))
	for _, mutate := range []func(*Manifest){
		func(m *Manifest) { m.Files[0].Size = nil },
		func(m *Manifest) { m.Files[0].Path = "../file.json" },
		func(m *Manifest) { m.Files[0].Path = "nested/path/file.json" },
		func(m *Manifest) { m.Files[1] = m.Files[0] },
		func(m *Manifest) { m.Files[0], m.Files[1] = m.Files[1], m.Files[0] },
		func(m *Manifest) { m.Files[0].Object = "git:missing" },
		func(m *Manifest) { m.Licenses = []string{"unapproved"} },
	} {
		var bad profile
		require.NoError(t, json.Unmarshal(raw, &bad))
		mutate(bad.Approved)
		// A self-consistent digest cannot authorize an invalid selection.
		bad.Approved.Digest = bad.selectionDigest(bad.Approved.Files, bad.Approved.Licenses)
		updated, err := json.Marshal(bad)
		require.NoError(t, err)
		require.Error(t, Validate(updated))
	}
}

func TestChangedSelectionBeforeDownload(t *testing.T) {
	for _, what := range []string{"path", "size", "lfs", "git", "more", "less", "license"} {
		t.Run(what, func(t *testing.T) {
			f := newModelFixture(t, "")
			files := f.metadata["siblings"].([]any)
			weight := files[0].(map[string]any)
			config := files[1].(map[string]any)
			switch what {
			case "path":
				weight["rfilename"] = "other.safetensors"
			case "size":
				config["size"] = 10
			case "lfs":
				weight["lfs"].(map[string]any)["sha256"] = strings.Repeat("d", 64)
			case "git":
				config["blobId"] = strings.Repeat("e", 40)
			case "more":
				f.metadata["siblings"] = append(files, map[string]any{"rfilename": "extra.json", "size": 1, "blobId": strings.Repeat("e", 40)})
			case "less":
				f.metadata["siblings"] = files[:2]
			case "license":
				var p profile
				require.NoError(t, json.Unmarshal(f.config, &p))
				p.Licenses = []string{"mit", "apache-2.0"}
				raw, err := json.Marshal(p)
				require.NoError(t, err)
				f.config = raw
				f.metadata["cardData"] = map[string]any{"license": "apache-2.0"}
			}
			require.ErrorContains(t, run(t.Context(), f.config, f), "approved manifest")
			require.Zero(t, f.fileRequests.Load())
			require.Zero(t, f.writes.Load())
		})
	}
}
