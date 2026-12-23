package scan_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"polinrider-scanner/internal/sample"
	"polinrider-scanner/internal/scan"
)

func do(t *testing.T, dir string) *scan.Result {
	r, err := scan.Run(context.Background(), scan.Options{Paths: []string{dir}, History: true})
	if err != nil || len(r.Errors) > 0 {
		t.Fatal(err, r.Errors)
	}
	return r
}

func count(r *scan.Result, w scan.Where) (n int) {
	for _, f := range r.Findings {
		if f.Where == w {
			n++
		}
		if w == scan.InHistory && f.Where == w && (f.Commit == "" || f.Cleanable()) {
			n += 1000
		}
	}
	return
}

func TestHistoryAndBranches(t *testing.T) {
	dir := sample.Repo(t, sample.Clean)
	sample.Must(t, dir, "checkout", "-qb", "other")
	sample.Write(t, dir, sample.Infected)
	sample.Must(t, dir, "add", "-A")
	sample.Must(t, dir, "commit", "-qm", "bad")
	sample.Must(t, dir, "checkout", "-q", "main")
	sample.Must(t, dir, "tag", "v1", "other")
	r := do(t, dir)
	for _, f := range r.Findings {
		if strings.Join(f.Branches, ",") != "other,tags/v1" {
			t.Errorf("%s: branches %v", f.Path, f.Branches)
		}
	}
	// package.json alone cannot be confirmed from history.
	if count(r, scan.InFiles) != 0 || count(r, scan.InHistory) < 2 || count(r, scan.InHistory) > 3 {
		t.Fatalf("%+v", r.Findings)
	}
}

func TestWorkspace(t *testing.T) {
	root := t.TempDir()
	for _, n := range []string{"a", "b/c"} {
		d := filepath.Join(root, filepath.FromSlash(n))
		sample.Write(t, d, map[string]string{"init": sample.Payload, "node_modules/x/init": sample.Payload})
		sample.Must(t, d, "init", "-q")
	}
	sample.Write(t, root, map[string]string{"plain/init": sample.Payload})
	r := do(t, root)
	if r.Repos != 2 || count(r, scan.InFiles) != 3 {
		t.Fatalf("%d repos, %+v", r.Repos, r.Findings)
	}
}

// A hostile repo must not be able to run commands through its git config.
func TestHostileConfig(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script")
	}
	dir := sample.Repo(t, sample.Infected)
	proof := filepath.Join(t.TempDir(), "ran")
	evil := filepath.Join(t.TempDir(), "evil.sh")
	os.WriteFile(evil, []byte("#!/bin/sh\ntouch '"+proof+"'\ncat\n"), 0o755)
	for _, k := range []string{"core.fsmonitor", "core.pager", "diff.external", "filter.x.clean", "filter.x.smudge", "diff.x.textconv", "gpg.program"} {
		sample.Must(t, dir, "config", k, evil)
	}
	sample.Write(t, dir, map[string]string{".gitattributes": "* filter=x diff=x\n"})
	do(t, dir)
	if _, err := scan.Staged(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(proof); err == nil {
		t.Fatal("the repo ran a command")
	}
}

func TestBrokenRepoIsReported(t *testing.T) {
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, ".git"), 0o755)
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(dir))
	r, err := scan.Run(context.Background(), scan.Options{Paths: []string{dir}, History: true})
	if err != nil || len(r.Errors) != 1 || !strings.Contains(r.Errors[0], "not checked") {
		t.Fatal(err, r.Errors)
	}
}
