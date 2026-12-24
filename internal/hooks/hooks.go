// Package hooks adds the scanner to a repo's git hooks without replacing
// hooks that are already there.
package hooks

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"configlantern/internal/scan"
)

const (
	begin = "# >>> configlantern >>>"
	end   = "# <<< configlantern <<<"
	// The app was called polinrider-scanner before 0.3.0. Its hooks still count,
	// and its name for saved hooks is kept so that they can be put back.
	oldBegin = "# >>> polinrider-scanner >>>"
	oldEnd   = "# <<< polinrider-scanner <<<"
	suffix   = ".before-polinrider"
)

// pre-commit can block. The others only warn: the files have already arrived.
var Names = []string{"pre-commit", "post-merge", "post-checkout", "post-rewrite"}

func git(repo string, args ...string) (string, error) {
	out, err := scan.Git(context.Background(), repo, false, args...).Output()
	return strings.TrimRight(string(out), "\r\n"), err
}

// folder returns the hooks folder git uses for this repo.
func folder(repo string) (string, error) {
	common, err := git(repo, "rev-parse", "--git-common-dir")
	if err != nil {
		return "", errors.New("not a git repo, or git is not installed")
	}
	dir, err := git(repo, "rev-parse", "--git-path", "hooks")
	if err != nil {
		return "", err
	}
	top, err := git(repo, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", err
	}
	abs := func(p string) string {
		p = filepath.FromSlash(p)
		if !filepath.IsAbs(p) {
			p = filepath.Join(repo, p)
		}
		if r, err := filepath.EvalSymlinks(p); err == nil {
			p = r
		}
		return p
	}
	dir, common, top = abs(dir), abs(common), abs(top)
	if !inside(common, dir) && !inside(top, dir) {
		return "", fmt.Errorf("this repo shares its hooks with others (%s). Add the scanner there by hand", dir)
	}
	return dir, nil
}

func inside(parent, p string) bool {
	rel, err := filepath.Rel(parent, p)
	return err == nil && filepath.IsLocal(rel)
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func block(name, exe string) string {
	exe = quote(filepath.ToSlash(exe))
	fail := ""
	if name == "pre-commit" {
		fail = " || exit $?"
	} else {
		fail = " || true"
	}
	return fmt.Sprintf(`%s
if [ -x %s ]; then
  %s hook %s "$@" </dev/null%s
else
  echo "configlantern was moved or removed, so nothing was scanned" >&2
fi
%s
`, begin, exe, exe, name, fail, end)
}

// Install adds the hooks, or updates them when already present.
func Install(repo, exe string) error {
	dir, err := folder(repo)
	if err != nil {
		return err
	}
	// Check every hook before changing any.
	for _, n := range Names {
		p := filepath.Join(dir, n)
		if st, err := os.Lstat(p); err == nil && !st.Mode().IsRegular() {
			return fmt.Errorf("%s is a link. Add the scanner by hand", p)
		}
		if _, err := git(repo, "ls-files", "--error-unmatch", "--", p); err == nil {
			return fmt.Errorf("%s is shared with your team through git. Add this line to it by hand: configlantern hook %s", p, n)
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, n := range Names {
		if err := install(filepath.Join(dir, n), n, exe); err != nil {
			return err
		}
	}
	return nil
}

func install(p, name, exe string) error {
	old, err := os.ReadFile(p)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	text := string(old)
	if without, had := strip(text); had {
		text = without
	}
	first, rest, _ := strings.Cut(text, "\n")
	shell := strings.HasPrefix(first, "#!") && strings.HasSuffix(strings.TrimSpace(first), "sh")
	active := true
	if st, err := os.Stat(p); err == nil && runtime.GOOS != "windows" {
		active = st.Mode()&0o111 != 0
	}
	if strings.TrimSpace(text) != "" && (!shell || !active) {
		// Another language, or switched off: keep it beside ours, unchanged.
		if _, err := os.Lstat(p + suffix); err == nil {
			return fmt.Errorf("%s already exists", p+suffix)
		}
		if err := os.Rename(p, p+suffix); err != nil {
			return err
		}
		text = ""
	}
	if text == "" {
		first = "#!/bin/sh"
		rest = "old=\"$0" + suffix + "\"\nif [ -x \"$old\" ]; then exec \"$old\" \"$@\"; fi\nexit 0\n"
	}
	if err := os.WriteFile(p, []byte(first+"\n"+block(name, exe)+rest), 0o755); err != nil {
		return err
	}
	return os.Chmod(p, 0o755)
}

func strip(s string) (string, bool) {
	had := false
	for _, m := range [][2]string{{begin, end}, {oldBegin, oldEnd}} {
		a := strings.Index(s, m[0])
		b := strings.Index(s, m[1])
		if a >= 0 && b > a {
			s, had = s[:a]+strings.TrimPrefix(s[b+len(m[1]):], "\n"), true
		}
	}
	return s, had
}

// Remove takes the scanner out and leaves earlier hooks as they were.
func Remove(repo string) error {
	dir, err := folder(repo)
	if err != nil {
		return err
	}
	for _, n := range Names {
		p := filepath.Join(dir, n)
		data, err := os.ReadFile(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		rest, had := strip(string(data))
		if !had {
			continue
		}
		if strings.Contains(rest, `old="$0`+suffix+`"`) { // a file we created
			if err := os.Remove(p); err != nil {
				return err
			}
			if err := os.Rename(p+suffix, p); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			continue
		}
		if err := os.WriteFile(p, []byte(rest), 0o755); err != nil {
			return err
		}
	}
	return nil
}

// Installed reports whether every hook is in place.
func Installed(repo string) (bool, error) {
	dir, err := folder(repo)
	if err != nil {
		return false, err
	}
	for _, n := range Names {
		data, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			return false, nil
		}
		if _, had := strip(string(data)); !had {
			return false, nil
		}
	}
	return true, nil
}

// Repos lists the git repos in a folder.
func Repos(root string) []string {
	var out []string
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		if p != root && scan.Skipped(d.Name()) {
			return fs.SkipDir
		}
		if _, err := os.Lstat(filepath.Join(p, ".git")); err == nil {
			out = append(out, p)
		}
		return nil
	})
	return out
}
