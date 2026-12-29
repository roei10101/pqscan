package walk

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func displays(files []File) []string {
	out := make([]string, len(files))
	for i, f := range files {
		out[i] = f.Display
	}
	return out
}

func TestFilesSkipsDependencyDirs(t *testing.T) {
	root := writeTree(t, map[string]string{
		"main.go":                 "package main",
		"pkg/tls.go":              "package pkg",
		"node_modules/lib/x.js":   "x",
		".terraform/modules/k.tf": "x",
		"vendor/golang.org/x.go":  "x",
		".git/config":             "x",
		"testdata/certs/leaf.pem": "x",
	})
	got, err := Files([]string{root}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"main.go", "pkg/tls.go", "testdata/certs/leaf.pem"}
	if !reflect.DeepEqual(displays(got), want) {
		t.Errorf("got %v, want %v", displays(got), want)
	}
}

func TestFilesExclude(t *testing.T) {
	root := writeTree(t, map[string]string{
		"a.go":            "a",
		"a_test.go":       "a",
		"testdata/x.pem":  "x",
		"docs/guide.md":   "x",
		"deep/nested/b.c": "x",
	})
	got, err := Files([]string{root}, Options{Exclude: []string{"*_test.go", "testdata", "docs/", "deep/nested/*"}})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"a.go"}; !reflect.DeepEqual(displays(got), want) {
		t.Errorf("got %v, want %v", displays(got), want)
	}
}

func TestFilesMaxSize(t *testing.T) {
	root := writeTree(t, map[string]string{"small.txt": "ab", "big.txt": "abcdefgh"})
	got, err := Files([]string{root}, Options{MaxFileSize: 4})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"small.txt"}; !reflect.DeepEqual(displays(got), want) {
		t.Errorf("got %v, want %v", displays(got), want)
	}
}

func TestFilesSingleFileRootAndDedup(t *testing.T) {
	root := writeTree(t, map[string]string{"conf/nginx.conf": "x"})
	file := filepath.Join(root, "conf", "nginx.conf")
	got, err := Files([]string{file, file}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Path != file || got[0].Display != filepath.ToSlash(file) {
		t.Errorf("unexpected result %+v", got)
	}
}

func TestFilesDoesNotFollowSymlinks(t *testing.T) {
	outside := writeTree(t, map[string]string{"secret.pem": "x"})
	root := writeTree(t, map[string]string{"a.go": "a"})
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	got, err := Files([]string{root}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"a.go"}; !reflect.DeepEqual(displays(got), want) {
		t.Errorf("got %v, want %v", displays(got), want)
	}
}

func TestFilesErrors(t *testing.T) {
	if _, err := Files([]string{filepath.Join(t.TempDir(), "missing")}, Options{}); err == nil {
		t.Error("missing root: want error")
	}
	if _, err := Files([]string{t.TempDir()}, Options{Exclude: []string{"["}}); err == nil {
		t.Error("bad pattern: want error")
	}
}
