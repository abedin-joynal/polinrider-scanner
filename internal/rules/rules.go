// Package rules decides whether a file's content is PolinRider malware.
// It only ever reads bytes: nothing from a scanned repo is executed.
package rules

import (
	"bytes"
	"path"
	"regexp"
	"strings"
)

type Severity string

const (
	Confirmed Severity = "confirmed" // known malware, may be cleaned automatically
	Review    Severity = "review"    // suspicious, a person must decide
)

// Action is what cleaning would do about a hit.
type Action string

const (
	Trim   Action = "trim"   // cut the injected code out of the file
	Script Action = "script" // remove `node init &&` from package.json
	Delete Action = "delete" // the whole file is malware
	Manual Action = "manual" // never changed automatically
)

type Hit struct {
	Line     int
	Severity Severity
	Title    string
	Snippet  string
	Action   Action
}

// Sibling returns the content of another file in the same folder, or nil.
type Sibling func(name string) []byte

const (
	longLine    = 500
	hugeLine    = 1000
	minPad      = 100
	minPayload  = 200
	snippetSize = 160
)

var (
	configFile  = regexp.MustCompile(`(?i)^(\.eslintrc|[\w.-]+\.config|gruntfile|gulpfile|truffle)\.[cm]?[jt]s$`)
	generated   = regexp.MustCompile(`(?i)(^|/)(dist|build|out|public|static|vendor|coverage)/|\.min\.`)
	padding     = regexp.MustCompile(`[ \t\x{00a0}]{100,}`)
	looksLikeJS = regexp.MustCompile(`module\.exports|require\(\s*['"]|\bfrom\s+['"]|global(This)?[.\[]`)
	exported    = regexp.MustCompile(`export\s+default|module\.exports|export\s*\{`)
	payloadTop  = regexp.MustCompile(`^\s*(global[.\[]|(var|let|const)\s+_(\$_|0x)|;?\(?\(?(async\s*)?function\b)`)
	ethMarker   = regexp.MustCompile(`global\.i\s*=\s*['"][A-Z]?\d+-`)
	// The attacker's version tag, such as global[x]='9-1234-1'.
	tagMarker  = regexp.MustCompile(`global\s*\[\s*['"](!|_V)['"]\s*\]\s*=\s*['"]\d+-`)
	initScript = regexp.MustCompile(`\bnode\s+(?:\./)?(init(?:\.[cm]?js)?)\s*(?:&&|&|;)\s*`)
	folderOpen = regexp.MustCompile(`(?i)"runOn"\s*:\s*"folderOpen"`)
	remoteRun  = regexp.MustCompile(`(?i)(curl|wget)\b[^\n]*\|\s*(ba|z|da)?sh\b|(curl|wget)\b[^\n]*\|\s*(cmd|node)\b|\b(iwr|irm|invoke-webrequest)\b`)
	nodeFont   = regexp.MustCompile(`(?i)\bnode\b[^\n]{0,200}\.(woff2?|ttf|otf|eot)\b`)
	pushBody   = "LAST_COMMIT_" + "DATE"

	traits = []*regexp.Regexp{
		regexp.MustCompile(`\beval\b`),
		regexp.MustCompile(`child_process`),
		regexp.MustCompile(`\bspawn\b`),
		regexp.MustCompile(`fromCharCode`),
		regexp.MustCompile(`createRequire`),
		regexp.MustCompile(`\bFunction\s*\(`),
		regexp.MustCompile(`_0x[0-9a-f]{4}`),
		regexp.MustCompile(`_\$_[0-9a-f]{4}`),
		regexp.MustCompile(`global(This)?\s*\[\s*['"]|global\.\w+\s*=`),
		regexp.MustCompile(`(\\x[0-9a-fA-F]{2}){8}`),
		regexp.MustCompile(`eth_getTransaction|trongrid|aptoslabs|bsc-dataseed`),
	}
)

var codeExt = map[string]bool{".js": true, ".cjs": true, ".mjs": true, ".jsx": true,
	".ts": true, ".cts": true, ".mts": true, ".tsx": true, ".vue": true, ".svelte": true, ".astro": true, "": true}
var fontExt = map[string]bool{".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true}
var lockFiles = map[string]bool{"package-lock.json": true, "pnpm-lock.yaml": true, "yarn.lock": true, "bun.lock": true}

// Interesting reports whether a file with this name needs its content read.
func Interesting(rel string) bool {
	base := path.Base(rel)
	ext := strings.ToLower(path.Ext(base))
	if strings.HasPrefix(base, ".") && strings.Count(base, ".") == 1 {
		return base == ".gitignore"
	}
	return codeExt[ext] || fontExt[ext] || lockFiles[base] || base == "package.json" ||
		isTasks(rel) || isSettings(rel) || isPushScript(base)
}

func isTasks(rel string) bool {
	rel = "/" + rel
	return strings.HasSuffix(rel, "/.vscode/tasks.json") || strings.HasSuffix(rel, "/.cursor/tasks.json")
}

func isPushScript(base string) bool {
	for _, s := range pushScripts {
		if strings.EqualFold(base, s) {
			return true
		}
	}
	return false
}

// Analyze checks one file. rel uses forward slashes.
func Analyze(rel string, data []byte, sib Sibling) []Hit {
	base := path.Base(rel)
	ext := strings.ToLower(path.Ext(base))
	switch {
	case isTasks(rel):
		return tasks(data)
	case isSettings(rel):
		return settings(data)
	case isPushScript(base):
		if bytes.Contains(data, []byte(pushBody)) {
			return []Hit{{1, Confirmed, "The attacker's script for pushing malware to GitHub", "", Delete}}
		}
		return []Hit{{1, Review, "File has the same name as the attacker's push script", "", Manual}}
	case base == ".gitignore":
		return ignoreFile(data)
	case base == "package.json":
		return packageJSON(data, sib)
	case lockFiles[base]:
		return packages(data, "Lock file includes a malicious npm package")
	case fontExt[ext]:
		return font(data)
	case ext == "" && base == "init":
		return initFile(data)
	case codeExt[ext]:
		if bytes.IndexByte(data[:min(len(data), 8000)], 0) >= 0 {
			return nil // binary
		}
		if isHook(rel) {
			if hits := hook(data); hits != nil {
				return hits
			}
		}
		return code(rel, data)
	}
	return nil
}

func hasMarker(s string) bool {
	for _, m := range strongMarkers {
		if strings.Contains(s, m) {
			return true
		}
	}
	n := 0
	for _, m := range weakMarkers {
		if strings.Contains(s, m) {
			n++
		}
	}
	return n >= 2 || ethMarker.MatchString(s) || tagMarker.MatchString(s)
}

func countTraits(s string) int {
	n := 0
	for _, t := range traits {
		if t.MatchString(s) {
			n++
		}
	}
	return n
}

// hiddenAt returns where whitespace padding starts and where the code pushed
// off screen by it begins.
func hiddenAt(line string) (padStart, codeStart int, ok bool) {
	for _, m := range padding.FindAllStringIndex(line, -1) {
		if len(strings.TrimSpace(line[m[1]:])) >= 80 {
			return m[0], m[1], true
		}
	}
	return 0, 0, false
}

func code(rel string, data []byte) []Hit {
	var hits []Hit
	config := configFile.MatchString(path.Base(rel))
	for i, line := range strings.Split(string(data), "\n") {
		if h, ok := codeLine(line, config, generated.MatchString(rel)); ok {
			h.Line = i + 1
			hits = append(hits, h)
		}
	}
	return hits
}

func codeLine(line string, config, gen bool) (Hit, bool) {
	marker := hasMarker(line)
	if !marker && len(line) < minPad+80 {
		return Hit{}, false
	}
	pad, start, padded := hiddenAt(line)
	body := line
	if padded {
		body = line[start:]
	}
	n := 0
	if padded || len(line) > hugeLine {
		n = countTraits(body)
	}
	hit := Hit{Snippet: snippet(body), Action: Manual}
	switch {
	case marker && len(line) >= longLine:
		hit.Severity, hit.Title = Confirmed, "Known PolinRider code"
	case padded && len(body) >= minPayload && (n >= 3 || config && n >= 2):
		hit.Severity, hit.Title = Confirmed, "Malicious code hidden off screen"
	case marker:
		hit.Severity, hit.Title = Review, "Mentions a PolinRider marker (this can be a detection tool)"
	case padded && n >= 1:
		hit.Severity, hit.Title = Review, "Code pushed off screen with spaces"
	case config && len(line) > hugeLine && n >= 1:
		hit.Severity, hit.Title = Review, "Very long line of unusual code in a build config"
	case !gen && len(line) > hugeLine && n >= 3:
		hit.Severity, hit.Title = Review, "Very long line that looks obfuscated"
	default:
		return Hit{}, false
	}
	if hit.Severity == Confirmed {
		if _, ok := cutLine(line, pad, padded); ok {
			hit.Action = Trim
		}
	}
	return hit, true
}

// cutLine returns the line without its payload. It gives up when it cannot
// tell where the payload starts.
func cutLine(line string, pad int, padded bool) (string, bool) {
	if padded {
		return strings.TrimRight(line[:pad], " \t\r\u00a0"), true
	}
	if payloadTop.MatchString(line) {
		return "", true
	}
	return "", false
}

func initFile(data []byte) []Hit {
	s := string(data)
	longest := 0
	for _, h := range code("init", data) {
		if h.Severity == Confirmed {
			return []Hit{{h.Line, Confirmed, "The `init` malware file", h.Snippet, Delete}}
		}
	}
	for _, l := range strings.Split(s, "\n") {
		longest = max(longest, len(l))
	}
	if !looksLikeJS.MatchString(s) && countTraits(s) < 3 {
		return nil
	}
	if strings.HasPrefix(s, "#!") && !strings.Contains(strings.SplitN(s, "\n", 2)[0], "node") {
		return nil
	}
	if longest > hugeLine && countTraits(s) >= 3 {
		return []Hit{{1, Confirmed, "The `init` malware file", snippet(s), Delete}}
	}
	return []Hit{{1, Review, "JavaScript in a file named `init` with no extension", snippet(s), Manual}}
}

func packageJSON(data []byte, sib Sibling) []Hit {
	var hits []Hit
	for i, line := range strings.Split(string(data), "\n") {
		m := initScript.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		h := Hit{i + 1, Review, "A script runs `node " + m[1] + "` before the real command", snippet(line), Manual}
		if sib != nil && maliciousTarget(m[1], sib) {
			h.Severity, h.Action, h.Title = Confirmed, Script, "A script starts the `init` malware"
		}
		hits = append(hits, h)
	}
	return append(hits, packages(data, "Depends on a malicious npm package")...)
}

func maliciousTarget(name string, sib Sibling) bool {
	data := sib(name)
	if data == nil {
		return false
	}
	for _, h := range Analyze(name, data, nil) {
		if h.Severity == Confirmed {
			return true
		}
	}
	return false
}

func packages(data []byte, title string) []Hit {
	var hits []Hit
	for i, line := range strings.Split(string(data), "\n") {
		for _, p := range badPackages {
			if at := strings.Index(line, p); at >= 0 && !nameChar(line, at-1) && !nameChar(line, at+len(p)) {
				hits = append(hits, Hit{i + 1, Confirmed, title + ": " + p + ". Uninstall it", snippet(line), Manual})
			}
		}
	}
	return hits
}

func nameChar(s string, i int) bool {
	if i < 0 || i >= len(s) {
		return false
	}
	c := s[i]
	return c == '-' || c == '_' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}

func ignoreFile(data []byte) []Hit {
	for i, line := range strings.Split(string(data), "\n") {
		if isPushScript(strings.TrimSpace(line)) {
			return []Hit{{i + 1, Review, "Sign of a past infection: the attacker's tool adds this line. Replace your GitHub keys", snippet(line), Manual}}
		}
	}
	return nil
}

func tasks(data []byte) []Hit {
	s := string(data)
	line := 1
	if m := folderOpen.FindStringIndex(s); m != nil {
		line += strings.Count(s[:m[0]], "\n")
	}
	if at := findHost(s); at >= 0 {
		return []Hit{{line, Confirmed, "VS Code task that downloads PolinRider", snippet(lineText(s, at)), Delete}}
	}
	if !folderOpen.MatchString(s) {
		return nil
	}
	if m := nodeFont.FindString(s); m != "" {
		return []Hit{{line, Confirmed, "VS Code task that runs a font file as code when the folder opens", snippet(m), Delete}}
	}
	if m := remoteRun.FindString(s); m != "" {
		return []Hit{{line, Review, "VS Code task that downloads and runs code when the folder opens", snippet(m), Manual}}
	}
	return []Hit{{line, Review, "VS Code task that runs when the folder opens. Check that you know it", "", Manual}}
}

func font(data []byte) []Hit {
	for _, magic := range []string{"wOFF", "wOF2", "\x00\x01\x00\x00", "OTTO", "true", "ttcf"} {
		if bytes.HasPrefix(data, []byte(magic)) {
			// A real font header can still carry an appended payload.
			if hasStrong(data) {
				return []Hit{{1, Confirmed, "Font file with PolinRider code inside", "", Delete}}
			}
			return nil
		}
	}
	s := string(data)
	text := !bytes.Contains(data[:min(len(data), 8000)], []byte{0}) // .eot fonts are binary
	if hasStrong(data) || text && countTraits(s) >= 2 {
		return []Hit{{1, Confirmed, "JavaScript malware disguised as a font", snippet(s), Delete}}
	}
	if text && looksLikeJS.MatchString(s) {
		return []Hit{{1, Review, "Font file that contains code", snippet(s), Manual}}
	}
	return nil
}

func hasStrong(data []byte) bool {
	for _, m := range strongMarkers {
		if bytes.Contains(data, []byte(m)) {
			return true
		}
	}
	return tagMarker.Match(data)
}

// Fix returns the cleaned content of a file, or remove=true when the whole
// file is malware. ok is false when it cannot be cleaned safely.
func Fix(rel string, data []byte, sib Sibling) (out []byte, remove, ok bool) {
	var did bool
	out = data
	for _, h := range Analyze(rel, data, sib) {
		if h.Severity != Confirmed {
			continue
		}
		switch h.Action {
		case Delete:
			return nil, true, true
		case Script:
			lines := strings.Split(string(out), "\n")
			lines[h.Line-1] = initScript.ReplaceAllString(lines[h.Line-1], "")
			out, did = []byte(strings.Join(lines, "\n")), true
		case Trim:
			lines := strings.Split(string(out), "\n")
			line := lines[h.Line-1]
			pad, _, padded := hiddenAt(line)
			cut, can := cutLine(line, pad, padded)
			if !can {
				return nil, false, false
			}
			if strings.HasSuffix(line, "\r") {
				cut += "\r"
			}
			lines[h.Line-1] = cut
			out, did = []byte(strings.Join(lines, "\n")), true
		}
	}
	if !did || len(bytes.TrimSpace(out)) == 0 {
		return nil, false, false
	}
	base := path.Base(rel)
	// A build config that no longer exports anything was cut in the wrong place.
	if configFile.MatchString(base) && !exported.Match(out) {
		return nil, false, false
	}
	for _, h := range Analyze(rel, out, sib) {
		if h.Severity == Confirmed && h.Action != Manual {
			return nil, false, false
		}
	}
	return out, false, true
}

func snippet(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > snippetSize {
		s = s[:snippetSize] + "…"
	}
	return Printable(s)
}

// Printable strips control characters, so that a hostile file cannot send
// escape sequences to the terminal.
func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r >= 127 && r < 160 || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
}
