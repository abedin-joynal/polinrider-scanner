package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"configlantern/internal/hooks"
	"configlantern/internal/sample"
)

var exe string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "configlantern it's")
	if err != nil {
		panic(err)
	}
	exe = filepath.Join(dir, "scanner")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", exe, ".").CombinedOutput(); err != nil {
		panic(string(out))
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func TestHooks(t *testing.T) {
	dir := sample.Repo(t, sample.Clean)
	hook := filepath.Join(dir, ".git", "hooks", "pre-commit")
	os.MkdirAll(filepath.Dir(hook), 0o755)
	mine := "#!/bin/sh\necho mine >> hook.log\n"
	os.WriteFile(hook, []byte(mine), 0o755)
	for range 2 { // installing twice must not add it twice
		if err := hooks.Install(dir, exe); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(hook)
	if strings.Count(string(b), "hook pre-commit") != 1 {
		t.Fatalf("%s", b)
	}
	// A clean commit works and still runs the old hook.
	sample.Write(t, dir, map[string]string{"a.js": "1\n"})
	sample.Must(t, dir, "add", "a.js")
	sample.Must(t, dir, "commit", "-qm", "ok")
	if _, err := os.Stat(filepath.Join(dir, "hook.log")); err != nil {
		t.Error("the existing hook did not run")
	}
	// An infected one is stopped, also with commit -a.
	sample.Write(t, dir, sample.Infected)
	if out, err := sample.Git(t, dir, "commit", "-qam", "bad"); err == nil || !strings.Contains(out, "commit was stopped") {
		t.Errorf("commit -a: %v %s", err, out)
	}
	sample.Must(t, dir, "add", "-A")
	if out, err := sample.Git(t, dir, "commit", "-qm", "bad"); err == nil || !strings.Contains(out, "init") {
		t.Errorf("commit: %v %s", err, out)
	}
	// Malware arriving through a merge gives a warning.
	sample.Must(t, dir, "checkout", "-qb", "bad")
	sample.Must(t, dir, "commit", "--no-verify", "-qm", "bad")
	sample.Must(t, dir, "checkout", "-q", "main")
	if out := sample.Must(t, dir, "merge", "bad"); !strings.Contains(out, "Do not install") {
		t.Errorf("merge: %s", out)
	}
	if err := hooks.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(hook); string(b) != mine {
		t.Errorf("the old hook changed: %q", b)
	}
	if _, err := os.Stat(filepath.Join(dir, ".git", "hooks", "post-merge")); err == nil {
		t.Error("post-merge was left behind")
	}
}

// Hooks from before the app was renamed can be updated and removed.
func TestOldNameHooks(t *testing.T) {
	for _, mine := range []string{"#!/bin/sh\necho mine\n", "#!/usr/bin/env perl\nprint 1;\n"} {
		dir := sample.Repo(t, sample.Clean)
		hook := filepath.Join(dir, ".git", "hooks", "pre-commit")
		os.MkdirAll(filepath.Dir(hook), 0o755)
		os.WriteFile(hook, []byte(mine), 0o755)
		if err := hooks.Install(dir, exe); err != nil {
			t.Fatal(err)
		}
		for _, n := range hooks.Names {
			p := filepath.Join(dir, ".git", "hooks", n)
			b, _ := os.ReadFile(p)
			b = []byte(strings.NewReplacer(">>> configlantern", ">>> polinrider-scanner", "<<< configlantern", "<<< polinrider-scanner").Replace(string(b)))
			os.WriteFile(p, b, 0o755)
		}
		if ok, _ := hooks.Installed(dir); !ok {
			t.Error("old hooks are not recognised")
		}
		if err := hooks.Install(dir, exe); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(hook); strings.Count(string(b), "hook pre-commit") != 1 || strings.Contains(string(b), "polinrider-scanner") {
			t.Errorf("not updated: %s", b)
		}
		if err := hooks.Remove(dir); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(hook); string(b) != mine {
			t.Errorf("the old hook changed: %q", b)
		}
	}
}

func TestOtherLanguageHook(t *testing.T) {
	dir := sample.Repo(t, sample.Clean)
	hook := filepath.Join(dir, ".git", "hooks", "pre-commit")
	os.MkdirAll(filepath.Dir(hook), 0o755)
	mine := "#!/usr/bin/env perl\nopen(F,'>hook.log');\n"
	os.WriteFile(hook, []byte(mine), 0o755)
	if err := hooks.Install(dir, exe); err != nil {
		t.Fatal(err)
	}
	sample.Write(t, dir, map[string]string{"a.js": "1\n"})
	sample.Must(t, dir, "add", "a.js")
	sample.Must(t, dir, "commit", "-qm", "ok")
	if _, err := os.Stat(filepath.Join(dir, "hook.log")); err != nil {
		t.Error("the existing hook did not run")
	}
	if err := hooks.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(hook); string(b) != mine {
		t.Errorf("the old hook changed: %q", b)
	}
}

func TestSharedHooksAreRefused(t *testing.T) {
	dir := sample.Repo(t, sample.Clean)
	sample.Must(t, dir, "config", "core.hooksPath", t.TempDir())
	if hooks.Install(dir, exe) == nil {
		t.Error("a hooks folder outside the repo must be refused")
	}
	sample.Write(t, dir, map[string]string{".husky/pre-commit": "npm test\n"})
	sample.Must(t, dir, "add", "-A")
	sample.Must(t, dir, "config", "core.hooksPath", ".husky")
	if err := hooks.Install(dir, exe); err == nil || !strings.Contains(err.Error(), "shared with your team") {
		t.Error("a hook tracked by git must be refused", err)
	}
}

func TestCommandLine(t *testing.T) {
	dir := sample.Repo(t, sample.Infected)
	t.Setenv("CONFIGLANTERN_QUARANTINE", filepath.Join(t.TempDir(), "q"))
	code := func(args ...string) int {
		cmd := exec.Command(exe, args...)
		cmd.Run()
		return cmd.ProcessState.ExitCode()
	}
	if c := code("scan", dir); c != 1 {
		t.Errorf("infected: exit %d", c)
	}
	if c := code("clean", "--no-history", dir); c != 1 { // no answer given
		t.Errorf("clean without an answer: exit %d", c)
	}
	if c := code("clean", "--yes", "--no-history", dir); c != 0 {
		t.Errorf("clean: exit %d", c)
	}
	if c := code("scan", dir); c != 1 {
		t.Errorf("infected history: exit %d", c)
	}
	if c := code("scan", filepath.Join(dir, "missing")); c != 2 {
		t.Errorf("missing folder: exit %d", c)
	}
}
