// Package scan finds repos and checks their files, branches and history.
package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"polinrider-scanner/internal/rules"
)

const maxFile = 5 << 20

type Where string

const (
	InFiles   Where = "files"
	InStaged  Where = "staged"
	InHistory Where = "history"
	OnMachine Where = "machine"
)

type Finding struct {
	ID     string `json:"id"`
	Repo   string `json:"repo"`
	Path   string `json:"path"` // relative to Repo, forward slashes
	Where  Where  `json:"where"`
	Commit string `json:"commit,omitempty"`
	// Branches whose newest version still has this (history only).
	Branches []string `json:"branches,omitempty"`
	Hash     string   `json:"-"` // of the file when it was scanned
	rules.Hit
}

// Cleanable reports whether "clean all" may touch this finding.
func (f Finding) Cleanable() bool {
	return f.Where == InFiles && f.Severity == rules.Confirmed && f.Action != rules.Manual
}

// OldOnly reports whether this is only in old commits, not on any branch.
func (f Finding) OldOnly() bool { return f.Where == InHistory && len(f.Branches) == 0 }

type Unread struct{ Path, Reason string }

type Result struct {
	mu       sync.Mutex
	Findings []Finding
	Unread   []Unread // anything that could not be checked
	Errors   []string // repos whose check failed
	Repos    int
	Files    int
	Started  time.Time
	Finished time.Time
}

func (r *Result) add(f Finding)        { r.Findings = append(r.Findings, f) }
func (r *Result) unread(p, why string) { r.Unread = append(r.Unread, Unread{p, why}) }

func (r *Result) Confirmed() (n int) {
	for _, f := range r.Findings {
		if f.Severity == rules.Confirmed {
			n++
		}
	}
	return
}

func (r *Result) merge(o *Result) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Findings = append(r.Findings, o.Findings...)
	r.Unread = append(r.Unread, o.Unread...)
	r.Errors = append(r.Errors, o.Errors...)
	r.Files += o.Files
}

func (r *Result) finish() {
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.Severity != b.Severity {
			return a.Severity == rules.Confirmed
		}
		if a.Repo != b.Repo {
			return a.Repo < b.Repo
		}
		if a.Where != b.Where {
			return a.Where < b.Where
		}
		if (len(a.Branches) > 0) != (len(b.Branches) > 0) {
			return len(a.Branches) > 0
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Line < b.Line
	})
	for i := range r.Findings {
		r.Findings[i].ID = fmt.Sprintf("f%d", i+1)
	}
}

type Options struct {
	Paths    []string // folders to search for repos
	Computer bool     // search this whole computer instead
	History  bool
	Progress func(string)
}

// Folders that hold installed packages or build output rather than source.
var skipDirs = map[string]bool{"node_modules": true, ".git": true, ".next": true, ".nuxt": true, ".turbo": true,
	".svelte-kit": true, ".venv": true, "venv": true, "__pycache__": true, ".cache": true, ".pnpm-store": true,
	"Backups.backupdb": true, ".Trash": true, ".Trashes": true, "$RECYCLE.BIN": true, "System Volume Information": true}

func skipPath(p string) bool {
	for _, part := range strings.Split(p, "/") {
		if skipDirs[part] {
			return true
		}
	}
	return false
}

func joinDir(rel, name string) string { return path.Join(path.Dir(rel), name) }

func isRepo(dir string) bool { _, err := os.Lstat(filepath.Join(dir, ".git")); return err == nil }

// Run performs a scan. The result is usable even when ctx was cancelled.
func Run(ctx context.Context, o Options) (*Result, error) {
	res := &Result{Started: time.Now()}
	progress := o.Progress
	if progress == nil {
		progress = func(string) {}
	}
	skip := map[string]bool{}
	roots := o.Paths
	if o.Computer {
		roots, skip = computerRoots()
		machine(res)
	}
	type job struct {
		dir string
		git bool
	}
	var jobs []job
	seen := map[string]bool{}
	for _, root := range roots {
		root, err := filepath.Abs(root)
		if err != nil {
			return nil, err
		}
		// A root that is itself a link would otherwise not be walked.
		if real, err := filepath.EvalSymlinks(root); err == nil {
			root = real
		}
		if st, err := os.Stat(root); err != nil {
			if o.Computer {
				continue
			}
			return nil, err
		} else if !st.IsDir() {
			return nil, fmt.Errorf("%s is not a folder", root)
		}
		if !o.Computer && !isRepo(root) && !seen[root] {
			seen[root] = true
			jobs = append(jobs, job{root, false}) // projects without git
		}
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				res.unread(p, reason(err))
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if !d.IsDir() {
				return nil
			}
			if p != root && (skipDirs[d.Name()] || skip[p]) {
				return fs.SkipDir
			}
			if isRepo(p) && !seen[p] {
				seen[p] = true
				jobs = append(jobs, job{p, true})
				res.Repos++
				progress("Found " + p)
			}
			return nil
		})
	}
	queue := make(chan job)
	var wg sync.WaitGroup
	for range min(max(1, runtime.NumCPU()/2), max(1, len(jobs))) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range queue {
				progress("Checking " + j.dir)
				one := &Result{}
				files(ctx, j.dir, one, j.git)
				if j.git && o.History && ctx.Err() == nil {
					if err := history(ctx, j.dir, one); err != nil && ctx.Err() == nil {
						one.Errors = append(one.Errors, j.dir+": branches and history were not checked: "+err.Error())
					}
				}
				res.merge(one)
			}
		}()
	}
	for _, j := range jobs {
		if ctx.Err() != nil {
			break
		}
		queue <- j
	}
	close(queue)
	wg.Wait()
	res.finish()
	res.Finished = time.Now()
	return res, ctx.Err()
}

func reason(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

// files checks the working files, ignored ones included. Nested repos are
// separate jobs, and links are never followed.
func files(ctx context.Context, root string, res *Result, reportErrors bool) {
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir // already listed while looking for repos
			}
			res.unread(p, reason(err))
			return nil
		}
		if d.IsDir() {
			if p != root && (skipDirs[d.Name()] || isRepo(p)) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if !rules.Interesting(rel) {
			return nil
		}
		data, err := ReadFile(p)
		if err != nil {
			res.unread(p, reason(err))
			return nil
		}
		res.Files++
		for _, h := range rules.Analyze(rel, data, SiblingOnDisk(p)) {
			res.add(Finding{Repo: root, Path: rel, Where: InFiles, Hash: Hash(data), Hit: h})
		}
		return nil
	})
}

// SiblingOnDisk reads files next to p.
func SiblingOnDisk(p string) rules.Sibling {
	return func(name string) []byte { d, _ := ReadFile(filepath.Join(filepath.Dir(p), name)); return d }
}

// ReadFile reads a regular file of at most 5 MB, without following a link.
func ReadFile(p string) ([]byte, error) {
	st, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st.Size() > maxFile {
		head := make([]byte, 8000)
		n, _ := io.ReadFull(f, head)
		if filepath.Ext(p) == "" && bytes.IndexByte(head[:n], 0) >= 0 {
			return nil, nil // a compiled program, which is not checked at any size
		}
		return nil, errors.New("larger than 5 MB")
	}
	return io.ReadAll(io.LimitReader(f, maxFile+1))
}

func Hash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// NotCovered says what a whole-computer scan leaves out.
const NotCovered = "Startup items, running programs, installed packages (node_modules), projects without Git and system folders are not checked in this version."

func computerRoots() ([]string, map[string]bool) {
	home, _ := os.UserHomeDir()
	skip := map[string]bool{}
	switch runtime.GOOS {
	case "windows":
		var roots []string
		for c := 'C'; c <= 'Z'; c++ {
			d := string(c) + `:\`
			if _, err := os.Stat(d); err == nil {
				roots = append(roots, d)
				for _, s := range []string{"Windows", "Program Files", "Program Files (x86)", "ProgramData"} {
					skip[d+s] = true
				}
			}
		}
		return roots, skip
	case "darwin":
		// ~/Library is private app data: reading it only triggers prompts.
		skip[filepath.Join(home, "Library")] = true
		return []string{"/Users", "/Volumes", "/opt", "/usr/local", "/srv"}, skip
	default:
		for _, s := range []string{"/proc", "/sys", "/dev", "/run", "/snap", "/boot", "/var/lib/docker", "/var/lib/containerd"} {
			skip[s] = true
		}
		return []string{"/"}, skip
	}
}

// machine looks for the folders this malware leaves in the home folder.
func machine(res *Result) {
	home, err := os.UserHomeDir()
	if err != nil {
		res.Errors = append(res.Errors, "home folder not found: "+err.Error())
		return
	}
	for _, c := range []struct{ rel, title string }{
		{".node_modules/.npm-ws.json", "File left by the `init` malware. This computer probably ran it"},
		{".npm-ws.pid", "File left by the `init` malware. This computer probably ran it"},
		{".node_modules", "Folder this malware installs into. Other tools rarely create it"},
	} {
		if _, err := os.Lstat(filepath.Join(home, filepath.FromSlash(c.rel))); err == nil {
			res.add(Finding{Repo: home, Path: c.rel, Where: OnMachine, Hit: rules.Hit{Severity: rules.Review, Title: c.title, Action: rules.Manual}})
		}
	}
}

// Skipped reports whether folders with this name are left out.
func Skipped(name string) bool { return skipDirs[name] }
