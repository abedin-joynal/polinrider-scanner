package scan

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"polinrider-scanner/internal/rules"
)

// Git runs a read-only git command. A hostile repo can put commands in its own
// config, so everything that could start one, or use the network, is off.
// inherit keeps the GIT_* variables that git gives to a hook.
func Git(ctx context.Context, dir string, inherit bool, args ...string) *exec.Cmd {
	safe := []string{"-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false", "-c", "core.pager=cat", "-c", "protocol.allow=never", "-c", "log.showSignature=false"}
	cmd := exec.CommandContext(ctx, "git", append(safe, args...)...)
	cmd.Dir = dir
	for _, e := range os.Environ() {
		if inherit || !strings.HasPrefix(strings.ToUpper(e), "GIT_") {
			cmd.Env = append(cmd.Env, e)
		}
	}
	cmd.Env = append(cmd.Env, "GIT_OPTIONAL_LOCKS=0", "GIT_NO_LAZY_FETCH=1", "GIT_TERMINAL_PROMPT=0", "GIT_NO_REPLACE_OBJECTS=1")
	hideWindow(cmd)
	return cmd
}

func gitOut(cmd *exec.Cmd) ([]byte, error) {
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git: %s", rules.Printable(strings.TrimSpace(firstLine(stderr.String())+" "+err.Error())))
	}
	return out, nil
}

func firstLine(s string) string { a, _, _ := strings.Cut(s, "\n"); return a }

// catFile streams objects through one `git cat-file --batch` process.
// Names that are missing, not blobs, or too large are passed with data == nil.
func catFile(ctx context.Context, dir string, inherit bool, names []string, each func(i int, data []byte, tooBig bool)) error {
	if len(names) == 0 {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := Git(ctx, dir, inherit, "cat-file", "--batch")
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		w := bufio.NewWriter(in)
		for _, n := range names {
			fmt.Fprintln(w, n)
		}
		w.Flush()
		in.Close()
	}()
	r := bufio.NewReaderSize(out, 1<<16)
	for i := range names {
		head, err := r.ReadString('\n')
		if err != nil {
			cancel()
			cmd.Wait()
			return fmt.Errorf("git cat-file stopped early: %w", err)
		}
		f := strings.Fields(head)
		if len(f) < 3 || strings.HasSuffix(strings.TrimSpace(head), " missing") {
			each(i, nil, false)
			continue
		}
		size, err := strconv.ParseInt(f[len(f)-1], 10, 64)
		if err != nil {
			each(i, nil, false)
			continue
		}
		if f[len(f)-2] != "blob" || size > maxFile {
			if _, err := io.CopyN(io.Discard, r, size+1); err != nil {
				return err
			}
			each(i, nil, f[len(f)-2] == "blob")
			continue
		}
		buf := make([]byte, size+1)
		if _, err := io.ReadFull(r, buf); err != nil {
			return err
		}
		each(i, buf[:size], false)
	}
	return cmd.Wait()
}

// history checks every version of every relevant file on every branch and tag.
func history(ctx context.Context, repo string, res *Result) error {
	cmd := Git(ctx, repo, false, "rev-list", "--objects", "--all")
	out, err := gitOut(cmd)
	if err != nil {
		return err
	}
	var ids, paths []string
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		id, p, ok := strings.Cut(sc.Text(), " ")
		if ok && p != "" && rules.Interesting(p) && !skipPath(p) {
			ids, paths = append(ids, id), append(paths, p)
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	type found struct {
		id, path string
		hit      rules.Hit
	}
	var all []found
	err = catFile(ctx, repo, false, ids, func(i int, data []byte, tooBig bool) {
		if tooBig {
			res.unread(filepath.Join(repo, paths[i])+" (in history)", "larger than 5 MB")
		}
		if data == nil {
			return
		}
		res.Files++
		for _, h := range rules.Analyze(paths[i], data, nil) {
			if h.Severity == rules.Confirmed {
				all = append(all, found{ids[i], paths[i], h})
				break
			}
		}
	})
	if err != nil {
		return err
	}
	paths = paths[:0]
	for _, f := range all {
		paths = append(paths, f.path)
	}
	live, err := onBranches(ctx, repo, paths)
	if err != nil {
		return err
	}
	for n, f := range all {
		if n >= 200 {
			res.unread(repo, fmt.Sprintf("%d more infected versions in history are not listed", len(all)-n))
			break
		}
		commit := ""
		if o, err := gitOut(Git(ctx, repo, false, "log", "--all", "--no-ext-diff", "--no-textconv", "--find-object="+f.id, "--format=%h %as", "--reverse")); err == nil {
			commit = strings.TrimSpace(firstLine(string(o)))
		}
		h := f.hit
		h.Action = rules.Manual
		res.add(Finding{Repo: repo, Path: f.path, Where: InHistory, Commit: commit, Branches: live[f.id], Hit: h})
	}
	return nil
}

// onBranches says which branches and tags have each file version right now.
// Those are the ones that infect the next person who checks them out.
func onBranches(ctx context.Context, repo string, paths []string) (map[string][]string, error) {
	live := map[string][]string{}
	if len(paths) == 0 {
		return live, nil
	}
	out, err := gitOut(Git(ctx, repo, false, "for-each-ref", "--format=%(refname)"))
	if err != nil {
		return nil, err
	}
	var in strings.Builder
	var refs []string
	seen := map[string]bool{}
	for _, p := range paths {
		if seen[p] {
			continue
		}
		seen[p] = true
		for _, ref := range strings.Fields(string(out)) {
			if strings.HasSuffix(ref, "/HEAD") {
				continue // another name for a branch already listed
			}
			fmt.Fprintf(&in, "%s:%s\n", ref, p)
			refs = append(refs, strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(ref, "refs/heads/"), "refs/remotes/"), "refs/"))
		}
	}
	cmd := Git(ctx, repo, false, "cat-file", "--batch-check")
	cmd.Stdin = strings.NewReader(in.String())
	if out, err = gitOut(cmd); err != nil {
		return nil, err
	}
	for i, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		if f := strings.Fields(line); i < len(refs) && len(f) == 3 && f[1] == "blob" {
			live[f[0]] = append(live[f[0]], refs[i])
		}
	}
	return live, nil
}

// Staged checks only what is about to be committed. For the pre-commit hook.
func Staged(ctx context.Context, dir string) (*Result, error) {
	res := &Result{Repos: 1}
	top, err := gitOut(Git(ctx, dir, true, "rev-parse", "--show-toplevel"))
	if err != nil {
		return nil, err
	}
	repo := filepath.FromSlash(strings.TrimRight(string(top), "\r\n"))
	out, err := gitOut(Git(ctx, dir, true, "diff", "--cached", "--name-only", "-z", "--no-ext-diff", "--no-textconv", "--no-renames", "--diff-filter=ACMRT"))
	if err != nil {
		return nil, err
	}
	for _, p := range strings.Split(string(out), "\x00") {
		if p == "" || strings.Contains(p, "\n") || !rules.Interesting(p) {
			continue
		}
		read := func(name string) (data []byte, big bool, err error) {
			err = catFile(ctx, dir, true, []string{":" + name}, func(_ int, d []byte, b bool) { data, big = d, b })
			return
		}
		data, big, err := read(p)
		if err != nil {
			return nil, err
		}
		if big {
			res.unread(p, "larger than 5 MB")
		}
		if data == nil {
			continue
		}
		res.Files++
		sib := func(name string) []byte { d, _, _ := read(joinDir(p, name)); return d }
		for _, h := range rules.Analyze(p, data, sib) {
			res.add(Finding{Repo: repo, Path: p, Where: InStaged, Hit: h})
		}
	}
	return res, nil
}
