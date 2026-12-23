package report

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

func TestSave(t *testing.T) {
	t.Setenv("POLINRIDER_REPORTS", filepath.Join(t.TempDir(), "r"))
	files := map[string]string{"init": sample.Payload}
	if runtime.GOOS != "windows" { // not a legal name there
		files["<img src=x>/init"] = sample.Payload
	}
	dir := sample.Repo(t, files)
	o := scan.Options{Paths: []string{dir}, History: true}
	r, err := scan.Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	a, err := Save(r, o, true)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(a)
	s := string(b)
	if strings.Contains(s, "<img") || strings.Contains(s, "_0xabcd") {
		t.Error("the report must not contain markup or malware code from a repo")
	}
	for _, want := range []string{"stopped early", "Still on:", "main", "init", "In current files"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q", want)
		}
	}
}
