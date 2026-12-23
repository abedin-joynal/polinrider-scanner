// Package report saves a dated, readable record of a scan.
package report

import (
	_ "embed"
	"html/template"
	"os"
	"path/filepath"
	"time"

	"polinrider-scanner/internal/rules"
	"polinrider-scanner/internal/scan"
)

const Version = "0.2.0"

//go:embed report.html
var source string

var page = template.Must(template.New("report").Funcs(template.FuncMap{
	"clean": rules.Printable,
	"when":  func(t time.Time) string { return t.Format("2 January 2006, 15:04:05 -07:00") },
}).Parse(source))

// Dir is where reports are saved.
func Dir() (string, error) {
	if d := os.Getenv("POLINRIDER_REPORTS"); d != "" {
		return filepath.Abs(d)
	}
	home, err := os.UserHomeDir()
	return filepath.Join(home, "PolinRider Reports"), err
}

type group struct {
	Title, Note string
	Items       []scan.Finding
}

// Save writes the report and returns its path. It leaves out the malware's own
// code, so that antivirus tools do not remove the report.
func Save(r *scan.Result, o scan.Options, stopped bool) (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	now := group{Title: "In current files and branches", Note: "Do not open, build or run these projects until they are cleaned."}
	old := group{Title: "In old commits only", Note: "Not in the current files or on any branch in this copy. Do not check out these commits."}
	for _, f := range r.Findings {
		if f.OldOnly() {
			old.Items = append(old.Items, f)
		} else {
			now.Items = append(now.Items, f)
		}
	}
	host, _ := os.Hostname()
	name := filepath.Join(dir, "polinrider-report-"+time.Now().Format("2006-01-02-150405.000")+".html")
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	err = page.Execute(f, map[string]any{"R": r, "O": o, "Stopped": stopped, "Host": host, "Version": Version,
		"Groups": []group{now, old}, "Confirmed": r.Confirmed(), "Review": len(r.Findings) - r.Confirmed(),
		"Unread": r.Unread[:min(len(r.Unread), 1000)], "NotCovered": scan.NotCovered})
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		os.Remove(name)
		return "", err
	}
	return name, nil
}
