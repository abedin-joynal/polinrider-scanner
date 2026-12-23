// Package sample builds harmless look-alikes of infected projects for tests.
package sample

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const Config = "const config = {\n  plugins: [\"@tailwindcss/postcss\"],\n};\n\nexport default config;"

// Payload has the shape of the malware but stops at once and does nothing.
var Payload = `throw 0;global.i="A0-test";const r=require("child_process");eval("");` + strings.Repeat("var _0xabcd=0;", 60)

var Infected = map[string]string{
	"apps/web/postcss.config.mjs": Config + strings.Repeat(" ", 500) + Payload + "\n",
	"apps/web/init":               Payload,
	"apps/web/package.json":       "{\n  \"scripts\": {\n    \"dev\": \"node init && next dev\",\n    \"build\": \"node init && next build\"\n  }\n}\n",
	"apps/web/public/icon.woff2":  Payload,
	"apps/web/page.tsx":           "export default function Page() { return null }\n",
}

var Clean = map[string]string{
	"apps/web/postcss.config.mjs": Config + "\n",
	"apps/web/package.json":       "{\n  \"scripts\": {\n    \"dev\": \"next dev\",\n    \"build\": \"next build\"\n  }\n}\n",
}

func Write(t testing.TB, dir string, files map[string]string) {
	t.Helper()
	for name, data := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func Git(t testing.TB, dir string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func Must(t testing.TB, dir string, args ...string) string {
	t.Helper()
	out, err := Git(t, dir, args...)
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return out
}

// Repo makes a git repo with one commit. The folder has a space on purpose.
func Repo(t testing.TB, files map[string]string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "my repo")
	Write(t, dir, files)
	Must(t, dir, "init", "-q", "-b", "main")
	Must(t, dir, "add", "-A")
	Must(t, dir, "commit", "-qm", "first")
	return dir
}
