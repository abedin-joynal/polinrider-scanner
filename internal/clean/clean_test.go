package clean_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"configlantern/internal/clean"
	"configlantern/internal/sample"
	"configlantern/internal/scan"
)

func get(t *testing.T, dir, name string) string {
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
	if err != nil {
		return "missing"
	}
	return string(b)
}

func do(t *testing.T, dir string, history bool) *scan.Result {
	r, err := scan.Run(context.Background(), scan.Options{Paths: []string{dir}, History: history})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Errors)+len(r.Unread) > 0 {
		t.Fatal(r.Errors, r.Unread)
	}
	return r
}

func TestCleanAndUndo(t *testing.T) {
	t.Setenv("CONFIGLANTERN_QUARANTINE", filepath.Join(t.TempDir(), "q"))
	dir := sample.Repo(t, sample.Infected)
	r := do(t, dir, false)
	if r.Confirmed() != 5 { // config, init, two scripts, font
		t.Fatalf("got %d: %+v", r.Confirmed(), r.Findings)
	}
	changes := clean.Plan(r.Findings)
	if get(t, dir, "apps/web/init") == "missing" {
		t.Fatal("planning must not change files")
	}
	b, err := clean.Apply(changes)
	if err != nil || len(b.Items) != 4 {
		t.Fatal(err, b)
	}
	for n, want := range sample.Clean {
		if got := get(t, dir, n); got != want {
			t.Errorf("%s: %q", n, got)
		}
	}
	if get(t, dir, "apps/web/init") != "missing" || get(t, dir, "apps/web/public/icon.woff2") != "missing" {
		t.Error("malware files are still there")
	}
	if get(t, dir, "apps/web/page.tsx") != sample.Infected["apps/web/page.tsx"] {
		t.Error("a normal file was changed")
	}
	if n := do(t, dir, false).Confirmed(); n != 0 {
		t.Errorf("%d left after cleaning", n)
	}
	// Undo restores everything except a file that was edited since.
	sample.Write(t, dir, map[string]string{"apps/web/package.json": "{}"})
	res, err := clean.Undo(b.ID)
	if err != nil {
		t.Fatal(err)
	}
	failed := 0
	for _, c := range res {
		if c.Error != "" {
			failed++
		}
	}
	if failed != 1 || get(t, dir, "apps/web/package.json") != "{}" {
		t.Error("an edited file must be left alone")
	}
	for _, n := range []string{"apps/web/init", "apps/web/postcss.config.mjs", "apps/web/public/icon.woff2"} {
		if get(t, dir, n) != sample.Infected[n] {
			t.Errorf("%s was not restored", n)
		}
	}
	if _, err := clean.Undo("../x"); err == nil {
		t.Error("bad id accepted")
	}
}

func TestChangedSinceScan(t *testing.T) {
	t.Setenv("CONFIGLANTERN_QUARANTINE", filepath.Join(t.TempDir(), "q"))
	dir := sample.Repo(t, sample.Infected)
	r := do(t, dir, false)
	sample.Write(t, dir, map[string]string{"apps/web/init": "new"})
	for _, c := range clean.Plan(r.Findings) {
		if filepath.Base(c.File) == "init" && c.Error == "" {
			t.Error("a file changed after the scan must not be cleaned")
		}
	}
}

// Cleanings from before the app was renamed can still be undone.
func TestOldNameFolder(t *testing.T) {
	home := t.TempDir()
	for _, k := range []string{"HOME", "XDG_CONFIG_HOME", "AppData"} {
		t.Setenv(k, home)
	}
	t.Setenv("CONFIGLANTERN_QUARANTINE", "")
	base, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	if d, _ := clean.Dir(); d != filepath.Join(base, "configlantern", "quarantine") {
		t.Error("new install:", d)
	}
	old := filepath.Join(base, "polinrider-scanner", "quarantine")
	os.MkdirAll(old, 0o700)
	if d, _ := clean.Dir(); d != old {
		t.Error("earlier install:", d)
	}
}
