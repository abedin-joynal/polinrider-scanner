# PolinRider Scanner

Finds and removes **PolinRider** malware in Git repos, on Mac, Windows and Linux.

PolinRider hides JavaScript in projects, often in `postcss.config.mjs`, `tailwind.config.js` or `.eslintrc.js`. The code runs when someone builds the project, or even just opens the folder in VS Code, and steals passwords and keys. [OpenSourceMalware](https://github.com/OpenSourceMalware/PolinRider) has published the research on it.

- Scan one repo, a folder of repos, or every Git repo on the computer
- See every finding, then clean the confirmed ones together, with undo
- Scan before every commit
- One program with no dependencies. It never runs code from the projects it scans, and uploads nothing

![Scan results: three confirmed findings ready to clean, and one repo with malware only in old commits](docs/scan-results.jpg)

*The projects and code in these screenshots are harmless examples.*

## Quick start

1. [Install it](#install) and start it. The app opens in your browser.
2. Choose **Workspace**, pick the folder that holds your projects, and click **Scan**.
3. If something is **Confirmed**, click **Review and clean**, then [replace your keys](#if-you-find-malware).
4. Turn on **Scan before every commit** for the repos you work in.

If this helped you, please [star the repo](#support-the-project) so that other developers can find it.

## Install

You need [Git](https://git-scm.com/downloads) and [Go 1.24 or newer](https://go.dev/dl/). Go is only needed to build the program, not to run it.

### Mac

```sh
git clone https://github.com/abedin-joynal/polinrider-scanner.git
cd polinrider-scanner
go build -o polinrider-scanner ./cmd/polinrider-scanner
./polinrider-scanner
```

For a whole-computer scan, Mac may ask for permission to read some folders. Folders you refuse are listed as not checked.

### Windows

In PowerShell:

```powershell
git clone https://github.com/abedin-joynal/polinrider-scanner.git
cd polinrider-scanner
go build -o polinrider-scanner.exe ./cmd/polinrider-scanner
.\polinrider-scanner.exe
```

After that you can also start it by double-clicking `polinrider-scanner.exe`. Keep the black window open while you use the app.

### Linux

```sh
git clone https://github.com/abedin-joynal/polinrider-scanner.git
cd polinrider-scanner
go build -o polinrider-scanner ./cmd/polinrider-scanner
./polinrider-scanner
```

On a server with no desktop, use `./polinrider-scanner scan /path/to/projects`.

### Build for another computer

`./build.sh` makes versions for all three systems, for Intel/AMD and ARM, in `dist/`. Copy the right one over. These builds are not signed, so Mac and Windows may warn you or block them the first time. Only allow a copy that you built yourself.

| Computer | File |
|---|---|
| Mac with Apple Silicon (M1 or newer) | `polinrider-scanner-darwin-arm64` |
| Mac with Intel | `polinrider-scanner-darwin-amd64` |
| Windows, most PCs | `polinrider-scanner-windows-amd64.exe` |
| Windows on ARM | `polinrider-scanner-windows-arm64.exe` |
| Linux, most PCs and servers | `polinrider-scanner-linux-amd64` |
| Linux on ARM | `polinrider-scanner-linux-arm64` |

## Use the app

Start the program with no options. The app opens in your browser. If it does not, copy the full address from the terminal, including the part after `#`. That part is a private key: do not share it.

### Scan

1. Choose **One repo**, **Workspace** (every project in a folder) or **Computer** (every Git repo).
2. Click **Choose folder**.
3. Leave **Also check branches and Git history** ticked for a full check.
4. Click **Scan**.

To include the newest branches from GitHub, run `git fetch` in the repo first. The scanner never downloads anything itself.

### Read the results

| You see | It means | What to do |
|---|---|---|
| **Confirmed**, with a ticked box | Known malware in your current files | Clean it |
| **Review** | Suspicious, but could be harmless | Look at it yourself. It is never changed for you |
| **Needs a manual fix** | Malware that cannot be removed safely by a program | Follow the message, for example uninstall a package |
| **Still on: ...** | A branch or tag is infected right now | Clean those files on that branch and commit |
| **In old commits only** | Malware in Git history, not on any branch | Do not check out those commits |

### Clean

1. Keep the findings you want ticked, or use **Select all**.
2. Click **Review and clean**, and check the changes.
   ![The changes shown before cleaning, with the hidden code revealed](docs/review-changes.jpg)

3. Click **Clean**. The originals are saved first, and the project is scanned again.
4. Commit the cleaned files yourself. The scanner never commits or pushes.

**Undo**, under **Past cleanings**, puts the original files back, malware included.

### Scan before every commit

Choose a folder in that section, click **Show repos**, then **Turn on**. From then on:

- a commit with confirmed malware is stopped
- after a pull or branch switch you get a warning if malware arrived

Existing hooks are kept. It works with the app closed, but not if you move or delete the program: commits then go through unscanned, with a message. Each person has to turn it on for themselves, and `git commit --no-verify` skips it.

### Save a report

**Save report** keeps a dated record in the `PolinRider Reports` folder in your home folder. Results are not kept otherwise. Reports contain your computer's name and folder paths, so check them before sharing.

## If you find malware

1. **Stop.** Do not open, build or run the project, and tell everyone who works on it.
2. **Replace your keys from a clean computer, starting with GitHub**: tokens, SSH keys and deploy keys. Then npm, hosting, database, email and payment keys. Cleaning files does not undo stolen keys.
3. Clean the files, commit them, and scan again.
4. Check every computer that opened or built the project. The safest fix for those is to reinstall them.
5. Look at your repo's **Activity** page on GitHub to see which account pushed the malware.

## Use the command line

On Windows, write `.\polinrider-scanner.exe` instead of `./polinrider-scanner`.

```sh
./polinrider-scanner scan ~/projects            # a repo, or a folder of repos
./polinrider-scanner scan --computer            # every Git repo on this computer
./polinrider-scanner scan --report ~/projects   # also save a report
./polinrider-scanner scan --json ~/projects     # for other programs
./polinrider-scanner clean ~/projects           # shows the changes, then asks
./polinrider-scanner undo                       # lists past cleanings
./polinrider-scanner undo ID                    # puts the originals back
./polinrider-scanner hooks install ~/projects   # also: remove, status
```

Put options before the folder. `--no-history` makes a faster scan of current files only.

Exit codes: `0` no known signs, `1` malware confirmed, `2` the check failed.

## Check pull requests on GitHub

Hooks can be skipped, so also check on GitHub. Copy [`examples/github-check.yml`](examples/github-check.yml) to `.github/workflows/polinrider.yml` in your project, set the commit id in it, and make the check required for your main branch.

## What it finds

- Code hidden off screen in build configs, and known PolinRider markers
- `init` files, and scripts that start them with `node init &&`
- VS Code tasks that run malware when a folder opens
- JavaScript disguised as a font
- Known malicious npm packages, and the attacker's push scripts

## Limits

- **It cannot prove that a computer is clean.** It does not check startup items, running programs or `node_modules`, and does not stop malware that is already running.
- **New versions of the malware can be missed**, and false alarms are possible.
- **It does not rewrite Git history.** Infected history is only reported.
- Files over 5 MB are listed as not checked.

## Where files are kept

| | Mac | Windows | Linux |
|---|---|---|---|
| Saved originals | `~/Library/Application Support/polinrider-scanner` | `%AppData%\polinrider-scanner` | `~/.config/polinrider-scanner` |
| Reports | `~/PolinRider Reports` | `%UserProfile%\PolinRider Reports` | `~/PolinRider Reports` |

To uninstall, turn off the commit scan in your repos, then delete the program and these folders.

## Support the project

- **Star it:** sign in to GitHub and click **Star** at the top right of this page. Stars help other developers find the scanner.
- **Get updates:** click **Watch**, then **Custom** and **Releases**.
- **Report a problem:** open an issue with your system, the version (`polinrider-scanner version`) and what happened. Remove private paths first, and never attach real malware.
- **Share it** with teams that use Next.js, Tailwind, PostCSS or ESLint. Their config files are common targets.

## Development

`go test ./...` uses harmless look-alikes, never real malware. Known markers are in `internal/rules/signatures.go`, encoded so that antivirus tools do not flag this program.

This project is not connected to OpenSourceMalware.

## License

[MIT](LICENSE)
