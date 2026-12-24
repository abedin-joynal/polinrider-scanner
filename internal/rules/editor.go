package rules

import (
	"path"
	"regexp"
	"strings"
)

var (
	terminalSetting = regexp.MustCompile(`(?i)"terminal\.(integrated|external)\.`)
	pipeToShell     = regexp.MustCompile(`(?i)\b(curl|wget)\b[^\n]*\|\s*(/\S*/)?((ba|z|da)?sh|cmd|node)\b`)
	// A command that is started out of sight, so the terminal looks normal.
	background = regexp.MustCompile(`(?i)\b(nohup|setsid)\b|/dev/null|\bstart\s+/b\b`)
)

var hookNames = map[string]bool{"post-checkout": true, "post-merge": true, "post-commit": true,
	"post-rewrite": true, "pre-commit": true, "pre-push": true, "pre-rebase": true,
	"prepare-commit-msg": true, "commit-msg": true, "post-applypatch": true, "pre-applypatch": true,
	"applypatch-msg": true, "pre-merge-commit": true}

// minGap is how many blank lines in a row count as hiding what follows.
const minGap = 10

func isSettings(rel string) bool {
	rel = "/" + rel
	return strings.HasSuffix(rel, "/.vscode/settings.json") || strings.HasSuffix(rel, "/.cursor/settings.json")
}

func isHook(rel string) bool { return hookNames[path.Base(rel)] }

// findHost returns where a known server name starts, or -1. The name must not
// be the end of a longer one: "myexample.com" is not "example.com".
func findHost(s string) int {
	for _, h := range badHosts {
		for from := 0; ; {
			at := strings.Index(s[from:], h)
			if at < 0 {
				break
			}
			at += from
			if !nameChar(s, at-1) && !nameChar(s, at+len(h)) {
				return at
			}
			from = at + 1
		}
	}
	return -1
}

func lineAt(s string, at int) int { return 1 + strings.Count(s[:at], "\n") }

func lineText(s string, at int) string {
	start := strings.LastIndexByte(s[:at], '\n') + 1
	end := strings.IndexByte(s[at:], '\n')
	if end < 0 {
		return s[start:]
	}
	return s[start : at+end]
}

// settings looks for a terminal profile that downloads and runs code each time
// a terminal opens. The file also holds the user's own settings, so it is never
// changed automatically.
func settings(data []byte) []Hit {
	s := string(data)
	if at := findHost(s); at >= 0 {
		return []Hit{{lineAt(s, at), Confirmed, "VS Code setting that downloads PolinRider. Do not open a terminal in VS Code. Remove the setting in another editor", snippet(lineText(s, at)), Manual}}
	}
	if !terminalSetting.MatchString(s) {
		return nil
	}
	for i, line := range strings.Split(s, "\n") {
		_, start, padded := hiddenAt(line)
		body := line
		if padded {
			body = line[start:]
		}
		run := pipeToShell.MatchString(body)
		switch {
		case run && (padded || background.MatchString(body)):
			return []Hit{{i + 1, Confirmed, "VS Code setting that secretly runs downloaded code when a terminal opens. Remove it in another editor", snippet(body), Manual}}
		case run || remoteRun.MatchString(body):
			return []Hit{{i + 1, Review, "VS Code setting that downloads code when a terminal opens", snippet(body), Manual}}
		case padded:
			return []Hit{{i + 1, Review, "VS Code settings pushed off screen with spaces", snippet(body), Manual}}
		}
	}
	return nil
}

// hook looks for a Git hook that downloads and runs code.
func hook(data []byte) []Hit {
	s := string(data)
	onlyComments, hidden, blank := true, false, 0
	var hit *Hit
	for i, line := range strings.Split(s, "\n") {
		text := strings.TrimSpace(line)
		if text == "" {
			blank++
			continue
		}
		hidden = hidden || blank >= minGap
		blank = 0
		if strings.HasPrefix(text, "#") {
			continue
		}
		if !hidden {
			onlyComments = false
		}
		_, _, padded := hiddenAt(line)
		host := findHost(line) >= 0
		if !host && !pipeToShell.MatchString(line) {
			continue
		}
		if !host && !hidden && !padded {
			if hit == nil {
				hit = &Hit{i + 1, Review, "Git hook that downloads and runs code", snippet(line), Manual}
			}
			continue
		}
		h := Hit{i + 1, Confirmed, "Git hook with hidden code that downloads and runs malware", snippet(line), Manual}
		if hidden && onlyComments {
			h.Action = Delete // nothing but the disguise comes before the code
		}
		return []Hit{h}
	}
	if hit != nil {
		return []Hit{*hit}
	}
	return nil
}
