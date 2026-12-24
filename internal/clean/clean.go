// Package clean removes confirmed malware. Originals are always saved first,
// and nothing here commits, pushes or rewrites git history.
package clean

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"configlantern/internal/rules"
	"configlantern/internal/scan"
)

type Change struct {
	File   string `json:"file"`
	Delete bool   `json:"delete"`
	Before string `json:"before"`
	After  string `json:"after"`
	Error  string `json:"error,omitempty"`

	old, new []byte
	mode     fs.FileMode
}

// Plan works out every change without writing anything.
func Plan(findings []scan.Finding) []Change {
	seen := map[string]bool{}
	var out []Change
	for _, f := range findings {
		file := filepath.Join(f.Repo, filepath.FromSlash(f.Path))
		if !f.Cleanable() || seen[file] {
			continue
		}
		seen[file] = true
		out = append(out, plan(f, file))
	}
	return out
}

func plan(f scan.Finding, file string) Change {
	c := Change{File: file}
	fail := func(s string) Change { c.Error = s; return c }
	if !filepath.IsLocal(filepath.FromSlash(f.Path)) {
		return fail("path leaves the repo")
	}
	// Refuse if a folder on the way was swapped for a link after the scan.
	root, err := filepath.EvalSymlinks(f.Repo)
	if err != nil {
		return fail(err.Error())
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(file))
	if err != nil {
		return fail(err.Error())
	}
	if dir != filepath.Dir(filepath.Join(root, filepath.FromSlash(f.Path))) {
		return fail("a folder in this path is a link")
	}
	data, err := scan.ReadFile(file)
	if err != nil {
		return fail(err.Error())
	}
	if scan.Hash(data) != f.Hash {
		return fail("changed since the scan. Scan again")
	}
	st, err := os.Lstat(file)
	if err != nil {
		return fail(err.Error())
	}
	c.old, c.mode = data, st.Mode().Perm()
	out, remove, ok := rules.Fix(f.Path, data, scan.SiblingOnDisk(file))
	if !ok {
		return fail("cannot be cleaned safely. Edit it by hand")
	}
	c.new, c.Delete = out, remove
	c.Before, c.After = diff(data, out, remove)
	return c
}

var spaces = regexp.MustCompile(`[ \t\x{00a0}]{40,}`)

func show(line string) string {
	line = spaces.ReplaceAllStringFunc(strings.TrimRight(line, "\r"), func(s string) string {
		return fmt.Sprintf(" [%d spaces hide this] ", len([]rune(s)))
	})
	if len(line) > 300 {
		line = fmt.Sprintf("%s… [%d more characters]", line[:300], len(line)-300)
	}
	return rules.Printable(line)
}

func diff(old, new []byte, remove bool) (string, string) {
	a := strings.Split(string(old), "\n")
	if remove {
		n := min(len(a), 5)
		for i := range n {
			a[i] = show(a[i])
		}
		return strings.Join(a[:n], "\n"), ""
	}
	b := strings.Split(string(new), "\n")
	var x, y []string
	for i := range a {
		if i < len(b) && a[i] != b[i] {
			x, y = append(x, show(a[i])), append(y, show(b[i]))
		}
	}
	return strings.Join(x, "\n"), strings.Join(y, "\n")
}

type Item struct {
	File  string      `json:"file"`
	Saved string      `json:"saved"`
	Mode  fs.FileMode `json:"mode"`
	Old   string      `json:"old"` // hash before
	New   string      `json:"new"` // hash after, empty if deleted
}

type Batch struct {
	ID    string    `json:"id"`
	Time  time.Time `json:"time"`
	Items []Item    `json:"items"`
}

// Dir is where originals are kept.
func Dir() (string, error) {
	if d := os.Getenv("CONFIGLANTERN_QUARANTINE"); d != "" {
		return filepath.Abs(d)
	}
	d, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(d, "configlantern", "quarantine")
	// The app was called polinrider-scanner before 0.3.0. Keep using its folder
	// where there is one, so that earlier cleanings can still be undone.
	old := filepath.Join(d, "polinrider-scanner", "quarantine")
	if exists(old) && !exists(dir) {
		return old, nil
	}
	return dir, nil
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// scramble keeps quarantined malware from being run by accident.
func scramble(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		out[i] = c ^ 0xA5
	}
	return out
}

// Apply saves every original, then writes the planned changes.
// Changes that fail get Error set. The rest still go ahead.
func Apply(changes []Change) (*Batch, error) {
	base, err := Dir()
	if err != nil {
		return nil, err
	}
	var r [3]byte
	rand.Read(r[:])
	b := &Batch{ID: time.Now().Format("20060102-150405-") + hex.EncodeToString(r[:]), Time: time.Now()}
	dir := filepath.Join(base, b.ID)
	for i := range changes {
		c := &changes[i]
		if c.Error != "" {
			continue
		}
		if len(b.Items) == 0 {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, err
			}
		}
		it := Item{File: c.File, Saved: fmt.Sprintf("%04d.quarantine", i+1), Mode: c.mode, Old: scan.Hash(c.old)}
		if !c.Delete {
			it.New = scan.Hash(c.new)
		}
		if err := os.WriteFile(filepath.Join(dir, it.Saved), scramble(c.old), 0o600); err != nil {
			return nil, fmt.Errorf("could not save the original, so nothing was changed: %w", err)
		}
		b.Items = append(b.Items, it)
	}
	if len(b.Items) == 0 {
		return nil, nil
	}
	m, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), m, 0o600); err != nil {
		return nil, fmt.Errorf("could not save the undo list, so nothing was changed: %w", err)
	}
	for i := range changes {
		c := &changes[i]
		if c.Error != "" {
			continue
		}
		if now, err := scan.ReadFile(c.File); err != nil || scan.Hash(now) != scan.Hash(c.old) {
			c.Error = "changed since the scan. Scan again"
			continue
		}
		if c.Delete {
			err = os.Remove(c.File)
		} else {
			err = write(c.File, c.new, c.mode)
		}
		if err != nil {
			c.Error = err.Error()
		}
	}
	return b, nil
}

// write replaces a file in one step, so a crash cannot leave half of it.
func write(file string, data []byte, mode fs.FileMode) error {
	t, err := os.CreateTemp(filepath.Dir(file), ".configlantern-*")
	if err != nil {
		return err
	}
	defer os.Remove(t.Name())
	_, err = t.Write(data)
	if err == nil {
		err = t.Sync()
	}
	if e := t.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Chmod(t.Name(), mode)
	}
	if err == nil {
		err = os.Rename(t.Name(), file)
	}
	return err
}

// Batches lists past cleanings, newest first.
func Batches() ([]Batch, error) {
	base, err := Dir()
	if err != nil {
		return nil, err
	}
	names, err := os.ReadDir(base)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Batch
	for _, n := range names {
		if b, err := load(n.Name()); err == nil {
			out = append(out, *b)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	return out, nil
}

func load(id string) (*Batch, error) {
	base, err := Dir()
	if err != nil {
		return nil, err
	}
	if id != filepath.Base(id) || !filepath.IsLocal(id) {
		return nil, errors.New("bad id")
	}
	data, err := os.ReadFile(filepath.Join(base, id, "manifest.json"))
	if err != nil {
		return nil, err
	}
	b := &Batch{}
	return b, json.Unmarshal(data, b)
}

// Undo puts the originals of one cleaning back, malware included. Files that
// were edited since are left alone. The saved copies are kept.
func Undo(id string) ([]Change, error) {
	b, err := load(id)
	if err != nil {
		return nil, err
	}
	base, _ := Dir()
	var out []Change
	for _, it := range b.Items {
		c := Change{File: it.File}
		c.Error = func() string {
			if !filepath.IsLocal(it.Saved) {
				return "bad undo list"
			}
			saved, err := os.ReadFile(filepath.Join(base, id, it.Saved))
			if err != nil {
				return err.Error()
			}
			old := scramble(saved)
			if scan.Hash(old) != it.Old {
				return "the saved copy is damaged"
			}
			now, err := scan.ReadFile(it.File)
			switch {
			case err == nil && scan.Hash(now) == it.Old:
				return "" // already back
			case err == nil && scan.Hash(now) == it.New:
			case errors.Is(err, fs.ErrNotExist) && it.New == "":
			default:
				return "edited since it was cleaned, so it was left alone"
			}
			if err := write(it.File, old, it.Mode); err != nil {
				return err.Error()
			}
			return ""
		}()
		out = append(out, c)
	}
	return out, nil
}
