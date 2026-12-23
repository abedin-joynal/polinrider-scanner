// polinrider-scanner finds and removes PolinRider malware in git repos.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"polinrider-scanner/internal/clean"
	"polinrider-scanner/internal/hooks"
	"polinrider-scanner/internal/report"
	"polinrider-scanner/internal/rules"
	"polinrider-scanner/internal/scan"
	"polinrider-scanner/internal/ui"
)

const usage = `polinrider-scanner finds and removes PolinRider malware in Git repos.

  polinrider-scanner                       open the app in your browser
  polinrider-scanner scan [folder]         scan a repo, or a folder of repos
  polinrider-scanner scan --computer       scan every repo on this computer
  polinrider-scanner clean [folder]        show the changes, then ask to clean
  polinrider-scanner undo [id]             list past cleanings, or undo one
  polinrider-scanner hooks install|remove|status [folder]
  polinrider-scanner version

Options for scan and clean, placed before the folder:
  --json         print JSON (scan only)
  --report       also save a dated report (scan only)
  --no-history   skip branches and history
  --yes          clean without asking (clean only)

Exit codes: 0 no known signs, 1 malware confirmed, 2 the check failed
`

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if len(args) == 0 {
		return check(ui.Serve(ctx, true))
	}
	switch cmd, rest := args[0], args[1:]; cmd {
	case "ui":
		fs := flag.NewFlagSet("ui", flag.ExitOnError)
		quiet := fs.Bool("no-open", false, "print the address instead of opening it")
		fs.Parse(rest)
		return check(ui.Serve(ctx, !*quiet))
	case "scan", "clean":
		return scanOrClean(ctx, cmd, rest)
	case "undo":
		return undo(rest)
	case "hooks":
		return hooksCmd(rest)
	case "hook":
		return hook(ctx, rest)
	case "version", "--version":
		fmt.Println(report.Version)
		return 0
	case "help", "-h", "--help":
		fmt.Print(usage)
		return 0
	}
	fmt.Fprint(os.Stderr, usage)
	return 2
}

func check(err error) int {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", rules.Printable(err.Error()))
		return 2
	}
	return 0
}

func scanOrClean(ctx context.Context, cmd string, args []string) int {
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	computer := fs.Bool("computer", false, "scan this whole computer")
	noHistory := fs.Bool("no-history", false, "skip branches and history")
	save := fs.Bool("report", false, "save a dated report")
	yes := fs.Bool("yes", false, "clean without asking")
	fs.Parse(args)
	paths := fs.Args()
	if len(paths) == 0 {
		paths = []string{"."}
	}
	o := scan.Options{Paths: paths, Computer: *computer, History: !*noHistory}
	res, err := scan.Run(ctx, o)
	if err != nil {
		return check(err)
	}
	if *save && cmd == "scan" {
		file, err := report.Save(res, o, false)
		if err != nil {
			return check(err)
		}
		fmt.Fprintln(os.Stderr, "Report saved:", file)
	}
	if *asJSON && cmd == "scan" {
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		e.Encode(res)
		return code(res)
	}
	print(res)
	if *computer {
		fmt.Println(scan.NotCovered)
	}
	if cmd == "scan" {
		return code(res)
	}
	changes := clean.Plan(res.Findings)
	if len(changes) == 0 {
		fmt.Println("Nothing here can be cleaned automatically.")
		return code(res)
	}
	fmt.Println("\nPlanned changes:")
	for _, c := range changes {
		switch {
		case c.Error != "":
			fmt.Printf("\n  SKIP    %s\n          %s\n", p(c.File), p(c.Error))
		case c.Delete:
			fmt.Printf("\n  DELETE  %s\n", p(c.File))
		default:
			fmt.Printf("\n  EDIT    %s\n  - %s\n  + %s\n", p(c.File), strings.ReplaceAll(c.Before, "\n", "\n  - "), strings.ReplaceAll(c.After, "\n", "\n  + "))
		}
	}
	if !*yes {
		fmt.Print("\nThe originals are saved first. Type yes to clean: ")
		a, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(a) != "yes" {
			fmt.Println("Nothing was changed.")
			return 1
		}
	}
	batch, err := clean.Apply(changes)
	if err != nil {
		return check(err)
	}
	for _, c := range changes {
		if c.Error != "" {
			fmt.Printf("  not cleaned: %s (%s)\n", p(c.File), p(c.Error))
		}
	}
	if batch != nil {
		fmt.Printf("\nTo undo: polinrider-scanner undo %s\n", batch.ID)
	}
	fmt.Println("\nScanning again:")
	if res, err = scan.Run(ctx, o); err != nil {
		return check(err)
	}
	print(res)
	fmt.Println("\n" + ui.NextSteps)
	return code(res)
}

func p(s string) string { return rules.Printable(s) }

func code(r *scan.Result) int {
	if r.Confirmed() > 0 {
		return 1
	}
	if len(r.Errors) > 0 {
		return 2
	}
	return 0
}

func print(r *scan.Result) {
	for _, f := range r.Findings {
		live := ""
		where := filepath.Join(f.Repo, filepath.FromSlash(f.Path))
		if f.Line > 0 {
			where += fmt.Sprintf(":%d", f.Line)
		}
		if f.Where == scan.InHistory {
			where += " (in Git history, first in " + f.Commit + ")"
			if len(f.Branches) > 0 {
				live = "           STILL ON: " + p(strings.Join(f.Branches, ", ")) + "\n"
			}
		}
		fmt.Printf("%-9s  %s\n           %s\n%s", strings.ToUpper(string(f.Severity)), p(where), p(f.Title), live)
	}
	for _, e := range r.Errors {
		fmt.Println("NOT CHECKED ", p(e))
	}
	for i, u := range r.Unread {
		if i == 20 {
			fmt.Printf("  ... and %d more that could not be read\n", len(r.Unread)-i)
			break
		}
		fmt.Printf("  could not read %s: %s\n", p(u.Path), p(u.Reason))
	}
	c := r.Confirmed()
	fmt.Printf("\n%d repos and %d files checked: %d confirmed, %d to review.\n", r.Repos, r.Files, c, len(r.Findings)-c)
	if len(r.Findings) == 0 {
		fmt.Println("No known signs of PolinRider found. This does not prove that it is clean.")
	}
}

func undo(args []string) int {
	if len(args) == 0 {
		list, err := clean.Batches()
		if err != nil {
			return check(err)
		}
		if len(list) == 0 {
			fmt.Println("Nothing has been cleaned yet.")
		}
		for _, b := range list {
			fmt.Printf("%s  %d file(s)\n", b.ID, len(b.Items))
		}
		return 0
	}
	changes, err := clean.Undo(args[0])
	if err != nil {
		return check(err)
	}
	bad := 0
	for _, c := range changes {
		if c.Error != "" {
			bad = 2
			fmt.Printf("not restored: %s (%s)\n", p(c.File), p(c.Error))
		} else {
			fmt.Printf("restored: %s\n", p(c.File))
		}
	}
	fmt.Println("Restored files contain the malware again. Do not build or run them.")
	return bad
}

func hooksCmd(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	dir := "."
	if len(args) > 1 {
		dir = args[1]
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return check(err)
	}
	exe, err := os.Executable()
	if err != nil {
		return check(err)
	}
	repos := hooks.Repos(dir)
	if len(repos) == 0 {
		return check(fmt.Errorf("no Git repos in %s", dir))
	}
	bad := 0
	for _, r := range repos {
		msg := ""
		switch args[0] {
		case "install":
			msg, err = "on", hooks.Install(r, exe)
		case "remove":
			msg, err = "off", hooks.Remove(r)
		case "status":
			var on bool
			if on, err = hooks.Installed(r); on {
				msg = "on"
			} else {
				msg = "off"
			}
		default:
			fmt.Fprint(os.Stderr, usage)
			return 2
		}
		if err != nil {
			bad, msg = 2, "error: "+err.Error()
		}
		fmt.Printf("%s: %s\n", p(r), p(msg))
	}
	return bad
}

// hook is what the installed git hooks call.
func hook(ctx context.Context, args []string) int {
	if len(args) == 0 {
		return 2
	}
	var res *scan.Result
	var err error
	block := args[0] == "pre-commit"
	if block {
		res, err = scan.Staged(ctx, ".")
	} else {
		// post-checkout passes 0 as its last argument for single files.
		if args[0] == "post-checkout" && args[len(args)-1] == "0" {
			return 0
		}
		res, err = scan.Run(ctx, scan.Options{Paths: []string{"."}})
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "polinrider-scanner:", p(err.Error()))
		return 2
	}
	if res.Confirmed() == 0 {
		return 0
	}
	fmt.Fprintln(os.Stderr, "\nPolinRider malware found:")
	for _, f := range res.Findings {
		if f.Severity == rules.Confirmed {
			fmt.Fprintf(os.Stderr, "  %s:%d  %s\n", p(f.Path), f.Line, p(f.Title))
		}
	}
	if block {
		fmt.Fprintln(os.Stderr, "\nThe commit was stopped. Run: polinrider-scanner clean")
	} else {
		fmt.Fprintln(os.Stderr, "\nDo not install, build or run this project. Run: polinrider-scanner clean")
	}
	return 1
}
