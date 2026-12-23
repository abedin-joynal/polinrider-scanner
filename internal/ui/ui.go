// Package ui serves the app to the user's own browser.
package ui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"polinrider-scanner/internal/clean"
	"polinrider-scanner/internal/hooks"
	"polinrider-scanner/internal/report"
	"polinrider-scanner/internal/scan"
)

//go:embed index.html
var page []byte

const NextSteps = `What to do next:
  1. Replace your keys, starting with GitHub: tokens, SSH keys and deploy keys. Then npm, hosting, database, email and payment keys.
     Use a different, clean computer. Cleaning files does not undo stolen keys.
  2. Commit the cleaned files. This tool never commits or pushes.
  3. Delete build caches and node_modules, then install again.
  4. If anyone ran an infected project on this computer, reinstall the computer.
  5. If Git history is infected, your team must agree on rewriting it, for example with git filter-repo.`

type server struct {
	ctx   context.Context
	quit  context.CancelFunc
	token string
	host  string

	mu       sync.Mutex
	busy     bool
	cancel   context.CancelFunc
	progress string
	last     scan.Options
	res      *scan.Result
	err      string
	stopped  bool
}

// Serve runs until the user quits.
func Serve(ctx context.Context, open bool) error {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	var b [32]byte
	rand.Read(b[:])
	ctx, quit := context.WithCancel(ctx)
	defer quit()
	s := &server{ctx: ctx, quit: quit, token: hex.EncodeToString(b[:]), host: l.Addr().String()}
	srv := &http.Server{Handler: s.handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		c, done := context.WithTimeout(context.Background(), 3*time.Second)
		defer done()
		srv.Shutdown(c)
	}()
	// The key is after #, which browsers never send over the network.
	url := "http://" + s.host + "/#" + s.token
	fmt.Println("PolinRider Scanner is open in your browser. If not, open this address:")
	fmt.Println(" ", url)
	fmt.Println("Press Ctrl+C to quit.")
	if open {
		openBrowser(url)
	}
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if cmd.Start() == nil {
		go cmd.Wait()
	}
}

func (s *server) handler() http.Handler {
	api := http.NewServeMux()
	api.HandleFunc("GET /api/state", s.state)
	api.HandleFunc("POST /api/browse", s.browse)
	api.HandleFunc("POST /api/scan", s.scan)
	api.HandleFunc("POST /api/stop", s.stop)
	api.HandleFunc("POST /api/preview", s.preview)
	api.HandleFunc("POST /api/clean", s.clean)
	api.HandleFunc("POST /api/report", s.report)
	api.HandleFunc("POST /api/reports", s.openReports)
	api.HandleFunc("GET /api/batches", s.batches)
	api.HandleFunc("POST /api/undo", s.undo)
	api.HandleFunc("POST /api/hooks", s.hooks)
	api.HandleFunc("POST /api/quit", func(w http.ResponseWriter, _ *http.Request) { reply(w, true); s.quit() })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if r.Host != s.host { // stops DNS rebinding
			http.Error(w, "wrong host", http.StatusForbidden)
			return
		}
		if r.URL.Path == "/" {
			h.Set("Content-Type", "text/html; charset=utf-8")
			w.Write(page)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Token")), []byte(s.token)) != 1 {
			http.Error(w, "wrong key", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		api.ServeHTTP(w, r)
	})
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, err error) {
	w.WriteHeader(http.StatusBadRequest)
	reply(w, map[string]string{"error": err.Error()})
}

func read(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		fail(w, err)
		return false
	}
	return true
}

type finding struct {
	scan.Finding
	Cleanable bool
}

func (s *server) state(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]any{"busy": s.busy, "progress": s.progress, "error": s.err, "stopped": s.stopped, "notCovered": scan.NotCovered, "nextSteps": NextSteps}
	if s.res != nil {
		list := []finding{}
		for _, f := range s.res.Findings {
			list = append(list, finding{f, f.Cleanable()})
		}
		out["result"] = map[string]any{"findings": list, "repos": s.res.Repos, "files": s.res.Files, "computer": s.last.Computer,
			"unread": s.res.Unread[:min(len(s.res.Unread), 200)], "unreadCount": len(s.res.Unread), "errors": s.res.Errors}
	}
	reply(w, out)
}

func (s *server) browse(w http.ResponseWriter, r *http.Request) {
	var in struct{ Path string }
	if !read(w, r, &in) {
		return
	}
	if in.Path == "" {
		in.Path, _ = os.UserHomeDir()
	}
	dir, err := filepath.Abs(in.Path)
	if err != nil {
		fail(w, err)
		return
	}
	list, err := os.ReadDir(dir)
	if err != nil {
		fail(w, err)
		return
	}
	type item struct {
		Name, Path string
		Repo       bool
	}
	items := []item{}
	for _, e := range list {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		_, err := os.Lstat(filepath.Join(p, ".git"))
		items = append(items, item{e.Name(), p, err == nil})
	}
	sort.Slice(items, func(i, j int) bool { return strings.ToLower(items[i].Name) < strings.ToLower(items[j].Name) })
	home, _ := os.UserHomeDir()
	quick := []string{home}
	switch runtime.GOOS {
	case "windows":
		for c := 'C'; c <= 'Z'; c++ {
			if _, err := os.Stat(string(c) + `:\`); err == nil {
				quick = append(quick, string(c)+`:\`)
			}
		}
	case "darwin":
		quick = append(quick, "/Volumes")
	default:
		quick = append(quick, "/")
	}
	_, err = os.Lstat(filepath.Join(dir, ".git"))
	reply(w, map[string]any{"path": dir, "parent": filepath.Dir(dir), "repo": err == nil, "items": items, "quick": quick})
}

var errBusy = errors.New("wait for the current scan to finish")

func (s *server) scan(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Mode, Path string
		History    bool
	}
	if !read(w, r, &in) {
		return
	}
	o := scan.Options{History: in.History}
	switch in.Mode {
	case "computer":
		o.Computer = true
	case "repo", "workspace":
		if !filepath.IsAbs(in.Path) {
			fail(w, errors.New("choose a folder first"))
			return
		}
		if _, err := os.Lstat(filepath.Join(in.Path, ".git")); err != nil && in.Mode == "repo" {
			fail(w, errors.New("that folder is not a Git repo. Choose Workspace to scan a folder of projects"))
			return
		}
		o.Paths = []string{in.Path}
	default:
		fail(w, errors.New("unknown scan"))
		return
	}
	if !s.start(o) {
		fail(w, errBusy)
		return
	}
	reply(w, true)
}

func (s *server) start(o scan.Options) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy {
		return false
	}
	ctx, cancel := context.WithCancel(s.ctx)
	s.busy, s.cancel, s.last, s.res, s.err, s.stopped, s.progress = true, cancel, o, nil, "", false, "Starting"
	o.Progress = func(p string) { s.mu.Lock(); s.progress = p; s.mu.Unlock() }
	go func() {
		defer cancel()
		res, err := scan.Run(ctx, o)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.busy, s.res = false, res
		if errors.Is(err, context.Canceled) {
			s.stopped = true
		} else if err != nil {
			s.err = err.Error()
		}
	}()
	return true
}

func (s *server) stop(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
	reply(w, true)
}

// chosen returns the findings that the user ticked, from the last scan only.
func (s *server) chosen(ids []string) ([]scan.Finding, error) {
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy {
		return nil, errBusy
	}
	if s.res == nil {
		return nil, errors.New("scan first")
	}
	var out []scan.Finding
	for _, f := range s.res.Findings {
		if want[f.ID] && f.Cleanable() {
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("nothing to clean is selected")
	}
	return out, nil
}

func (s *server) preview(w http.ResponseWriter, r *http.Request) {
	var in struct{ IDs []string }
	if !read(w, r, &in) {
		return
	}
	f, err := s.chosen(in.IDs)
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, clean.Plan(f))
}

func (s *server) clean(w http.ResponseWriter, r *http.Request) {
	var in struct{ IDs []string }
	if !read(w, r, &in) {
		return
	}
	f, err := s.chosen(in.IDs)
	if err != nil {
		fail(w, err)
		return
	}
	changes := clean.Plan(f)
	batch, err := clean.Apply(changes)
	if err != nil {
		fail(w, err)
		return
	}
	s.mu.Lock()
	o := s.last
	s.mu.Unlock()
	s.start(o) // always check again
	reply(w, map[string]any{"changes": changes, "batch": batch})
}

func (s *server) report(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy || s.res == nil {
		fail(w, errors.New("scan first"))
		return
	}
	file, err := report.Save(s.res, s.last, s.stopped)
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, file)
}

func (s *server) openReports(w http.ResponseWriter, _ *http.Request) {
	dir, err := report.Dir()
	if err == nil {
		err = os.MkdirAll(dir, 0o700)
	}
	if err != nil {
		fail(w, err)
		return
	}
	openBrowser(dir)
	reply(w, true)
}

func (s *server) batches(w http.ResponseWriter, _ *http.Request) {
	b, err := clean.Batches()
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, b)
}

func (s *server) undo(w http.ResponseWriter, r *http.Request) {
	var in struct{ ID string }
	if !read(w, r, &in) {
		return
	}
	c, err := clean.Undo(in.ID)
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, c)
}

func (s *server) hooks(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Path, Action string
		Only         bool // this repo, without repos inside it
	}
	if !read(w, r, &in) {
		return
	}
	if !filepath.IsAbs(in.Path) {
		fail(w, errors.New("choose a folder first"))
		return
	}
	exe, err := os.Executable()
	if err != nil {
		fail(w, err)
		return
	}
	type row struct {
		Repo  string
		On    bool
		Error string
	}
	rows := []row{}
	repos := []string{in.Path}
	if !in.Only {
		repos = hooks.Repos(in.Path)
	}
	for _, repo := range repos {
		var err error
		switch in.Action {
		case "install":
			err = hooks.Install(repo, exe)
		case "remove":
			err = hooks.Remove(repo)
		}
		x := row{Repo: repo}
		if err == nil {
			x.On, err = hooks.Installed(repo)
		}
		if err != nil {
			x.Error = err.Error()
		}
		rows = append(rows, x)
	}
	reply(w, rows)
}
