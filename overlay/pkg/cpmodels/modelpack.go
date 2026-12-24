// SPDX-License-Identifier: Apache-2.0

package cpmodels

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/types"
	model "github.com/modelpack/model-spec/specs-go/v1"
)

// Marshal maps with sorted keys, matching integrations/model-sync/model_sync.py.
// Both importers compute the same manifest digest for a given selection.
type object = map[string]any

func descriptor(media, digest string, size int64) object {
	return object{"mediaType": media, "digest": "sha256:" + digest, "size": size}
}

func (s *importer) store(media string, data object) (object, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	if err := os.WriteFile(path.Join(s.root, "blobs/sha256", digest), raw, 0600); err != nil {
		return nil, err
	}
	return descriptor(media, digest, int64(len(raw))), nil
}

func layer(f file, digest string) object {
	item := descriptor(media(f.Name), digest, *f.Size)
	attrs, _ := json.Marshal(object{
		"name": f.Name, "mode": 0644, "uid": 0, "gid": 0, "size": *f.Size, "mtime": "1970-01-01T00:00:00Z", "typeflag": 48,
	})
	item["annotations"] = map[string]string{
		"org.opencontainers.image.title": f.Name, model.AnnotationFilepath: f.Name,
		model.AnnotationMediaTypeUntested: "true", model.AnnotationFileMetadata: string(attrs),
	}
	return item
}

// Prepare the manifest first. Git content needs hashing for OCI, while LFS
// already supplies SHA-256 and can wait for the immutable tag lookup.
func (s *importer) prepare(ctx context.Context, files []file, licenses []string) (v1.Image, error) {
	if err := os.MkdirAll(path.Join(s.root, "blobs/sha256"), 0700); err != nil {
		return nil, err
	}
	layers := make([]object, 0, len(files))
	diffs := make([]string, 0, len(files))
	for _, f := range files {
		var digest string
		if f.LFS != nil {
			digest = f.LFS.SHA
		} else {
			var err error
			digest, err = s.download(ctx, f)
			if err != nil {
				return nil, err
			}
		}
		layers = append(layers, layer(f, digest))
		diffs = append(diffs, "sha256:"+digest)
	}
	source := hub + s.Model + "/tree/" + s.Revision
	config, err := s.store(model.MediaTypeModelConfig, object{
		"descriptor": object{"name": s.Model, "revision": s.Revision, "sourceURL": source, "licenses": licenses},
		"modelfs":    object{"type": "layers", "diffIds": diffs}, "config": object{},
	})
	if err != nil {
		return nil, err
	}
	manifest, err := s.store(string(types.OCIManifestSchema1), object{
		"schemaVersion": 2, "mediaType": types.OCIManifestSchema1, "artifactType": model.ArtifactTypeModelManifest,
		"config": config, "layers": layers, "annotations": object{
			"org.opencontainers.image.source": source, "org.opencontainers.image.revision": s.Revision,
		},
	})
	if err != nil {
		return nil, err
	}
	index, err := json.Marshal(object{"schemaVersion": 2, "manifests": []object{manifest}})
	if err != nil {
		return nil, err
	}
	if err = os.WriteFile(path.Join(s.root, "index.json"), index, 0600); err != nil {
		return nil, err
	}
	if err = os.WriteFile(path.Join(s.root, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0600); err != nil {
		return nil, err
	}
	return layout.Path(s.root).Image(v1.Hash{})
}
