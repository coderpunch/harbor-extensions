// SPDX-License-Identifier: Apache-2.0
package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestTrust(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TMPDIR", root)
	internal, custom := filepath.Join(root, "ssl"), filepath.Join(root, "custom")
	if paths, err := certificates(internal, custom); err != nil || len(paths) > 0 {
		t.Fatal(paths, err)
	}
	for _, dir := range []string{internal, custom, filepath.Join(internal, "core"), filepath.Join(internal, "empty")} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, text string) {
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(internal, "job_service.crt"), "leaf")
	write(filepath.Join(internal, "ca.crt"), "root")
	write(filepath.Join(internal, "core", "..data"), "rotated")
	if err := os.Symlink("..data", filepath.Join(internal, "core", "ca.crt")); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(custom, "skip.key"), "private")
	write(filepath.Join(custom, "custom.pem"), "custom")
	paths, err := certificates(internal, custom)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{filepath.Join(internal, "ca.crt"), filepath.Join(internal, "core", "ca.crt"), filepath.Join(custom, "custom.pem")}
	if !reflect.DeepEqual(paths, want) {
		t.Fatal(paths)
	}
	base := filepath.Join(root, "ca")
	write(base, "base")
	path, err := bundle(base, paths)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "base\nroot\nrotated\ncustom\n" {
		t.Fatal(string(data), err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal(st, err)
	}
	if _, err := bundle(base, []string{base + ".missing"}); err == nil {
		t.Fatal("accepted missing CA")
	}
	if run([]string{"unknown"}) == nil {
		t.Fatal("accepted unknown service")
	}
}
