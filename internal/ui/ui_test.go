package ui

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"polinrider-scanner/internal/sample"
)

func TestServer(t *testing.T) {
	t.Setenv("POLINRIDER_QUARANTINE", filepath.Join(t.TempDir(), "q"))
	dir := sample.Repo(t, sample.Infected)
	s := &server{ctx: context.Background(), quit: func() {}, token: "secret"}
	ts := httptest.NewServer(s.handler())
	defer ts.Close()
	s.host = strings.TrimPrefix(ts.URL, "http://")

	call := func(name, token, host string, body any) (int, string) {
		t.Helper()
		var r io.Reader
		method := "GET"
		if body != nil {
			b, _ := json.Marshal(body)
			r, method = strings.NewReader(string(b)), "POST"
		}
		req, _ := http.NewRequest(method, ts.URL+"/api/"+name, r)
		req.Header.Set("X-Token", token)
		if host != "" {
			req.Host = host
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		out, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(out)
	}
	if c, _ := call("state", "", "", nil); c != 403 {
		t.Error("no key:", c)
	}
	if c, _ := call("state", "secret", "evil.example", nil); c != 403 {
		t.Error("other host:", c)
	}
	if c, _ := call("clean", "secret", "", map[string]any{"IDs": []string{"f1"}}); c != 400 {
		t.Error("clean before a scan:", c)
	}
	wait := func() (st struct {
		Busy   bool
		Result struct {
			Findings []struct {
				ID        string
				Cleanable bool
			}
		}
	}) {
		for range 200 {
			_, b := call("state", "secret", "", nil)
			json.Unmarshal([]byte(b), &st)
			if !st.Busy {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal("the scan never finished")
		return
	}
	if c, b := call("scan", "secret", "", map[string]any{"Mode": "repo", "Path": dir}); c != 200 {
		t.Fatal(c, b)
	}
	var ids []string
	for _, f := range wait().Result.Findings {
		if f.Cleanable {
			ids = append(ids, f.ID)
		}
	}
	if len(ids) != 5 {
		t.Fatal(ids)
	}
	if c, b := call("clean", "secret", "", map[string]any{"IDs": ids}); c != 200 {
		t.Fatal(c, b)
	}
	if n := len(wait().Result.Findings); n != 0 {
		t.Error("left after cleaning:", n)
	}
}
