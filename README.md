# ConfigLantern

Finds malware hidden in config files, on Mac, Windows and Linux. It detects and removes **PolinRider**, which hides off the edge of your screen.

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

You need [Git](https://git-scm.com/downloads). Then download the file for your computer from the [latest release](https://github.com/abedin-joynal/configlantern/releases/latest):

| Computer | File |
|---|---|
| Mac with Apple Silicon (M1 or newer) | `configlantern-darwin-arm64.tar.gz` |
| Mac with Intel | `configlantern-darwin-amd64.tar.gz` |
| Windows, most PCs | `configlantern-windows-amd64.zip` |
| Windows on ARM | `configlantern-windows-arm64.zip` |
| Linux, most PCs and servers | `configlantern-linux-amd64.tar.gz` |
| Linux on ARM | `configlantern-linux-arm64.tar.gz` |

The commands below use the most common file for each system. Change the name if yours is different.

### Mac

```sh
curl -fLO https://github.com/abedin-joynal/configlantern/releases/latest/download/configlantern-darwin-arm64.tar.gz
tar -xzf configlantern-darwin-arm64.tar.gz
./configlantern
```

If you download it with a browser instead, Mac blocks it the first time because it is not signed. After [checking the download](#check-your-download), open **System Settings > Privacy & Security** and click **Open Anyway**.

For a whole-computer scan, Mac may ask for permission to read some folders. Folders you refuse are listed as not checked.

### Windows

In PowerShell:

```powershell
Invoke-WebRequest https://github.com/abedin-joynal/configlantern/releases/latest/download/configlantern-windows-amd64.zip -OutFile configlantern.zip
Expand-Archive configlantern.zip -DestinationPath configlantern
.\configlantern\configlantern.exe
```

You can also unzip it and double-click `configlantern.exe`. Windows may show a warning because it is not signed: [check the download](#check-your-download) before you choose **More info > Run anyway**. Keep the black window open while you use the app.

### Linux

```sh
curl -fLO https://github.com/abedin-joynal/configlantern/releases/latest/download/configlantern-linux-amd64.tar.gz
tar -xzf configlantern-linux-amd64.tar.gz
./configlantern
```

On a server with no desktop, use `./configlantern scan /path/to/projects`.

### Check your download

GitHub builds every download from the code in this repo. With the [GitHub CLI](https://cli.github.com) you can prove that yours is one of them:

```sh
gh attestation verify configlantern-darwin-arm64.tar.gz --repo abedin-joynal/configlantern
```

Or compare its checksum with `SHA256SUMS` in the release. Use `shasum -a 256 FILE` on Mac, `sha256sum FILE` on Linux, or `Get-FileHash FILE` on Windows.

### Build it yourself

You need [Go 1.24 or newer](https://go.dev/dl/).

```sh
git clone https://github.com/abedin-joynal/configlantern.git
cd configlantern
go build -o configlantern ./cmd/configlantern
```

On Windows, use `-o configlantern.exe`. `./build.sh` makes every version at once, in `dist/`.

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

**Save report** keeps a dated record in the `ConfigLantern Reports` folder in your home folder. Results are not kept otherwise. Reports contain your computer's name and folder paths, so check them before sharing.

## If you find malware

1. **Stop.** Do not open, build or run the project, and tell everyone who works on it.
2. **Replace your keys from a clean computer, starting with GitHub**: tokens, SSH keys and deploy keys. Then npm, hosting, database, email and payment keys. Cleaning files does not undo stolen keys.
3. Clean the files, commit them, and scan again.
4. Check every computer that opened or built the project. The safest fix for those is to reinstall them.
5. Look at your repo's **Activity** page on GitHub to see which account pushed the malware.

## Use the command line

On Windows, write `.\configlantern.exe` instead of `./configlantern`.

```sh
./configlantern scan ~/projects            # a repo, or a folder of repos
./configlantern scan --computer            # every Git repo on this computer
./configlantern scan --report ~/projects   # also save a report
./configlantern scan --json ~/projects     # for other programs
./configlantern clean ~/projects           # shows the changes, then asks
./configlantern undo                       # lists past cleanings
./configlantern undo ID                    # puts the originals back
./configlantern hooks install ~/projects   # also: remove, status
```

Put options before the folder. `--no-history` makes a faster scan of current files only.

Exit codes: `0` no known signs, `1` malware confirmed, `2` the check failed.

## Check pull requests on GitHub

Hooks can be skipped, so also check on GitHub. Add this step after `actions/checkout`:

```yaml
- uses: abedin-joynal/configlantern@fdbc1801792256b65db25f8d088f04f4c4f23819
```

Or copy the complete file, [`examples/github-check.yml`](examples/github-check.yml), to `.github/workflows/polinrider.yml`. Then make the check required for your main branch. The long id fixes the exact version, so that nobody can change the code you run.

It checks the files in the pull request. To check branches and history too, set `history: true` on this step and `fetch-depth: 0` on the checkout.

## What it finds

- Code hidden off screen in build configs, and known PolinRider markers
- `init` files, and scripts that start them with `node init &&`
- VS Code tasks that run malware when a folder opens
- VS Code and Cursor settings that run malware when a terminal opens
- Git hooks in the project that download malware when you switch branches
- JavaScript disguised as a font
- Known malicious npm packages, and the attacker's push scripts

## Limits

- **It cannot prove that a computer is clean.** It does not check startup items, running programs or `node_modules`, and does not stop malware that is already running.
- **New versions of the malware can be missed**, and false alarms are possible.
- **It does not check hooks inside the `.git` folder**, or change VS Code settings for you. It shows the line to remove.
- **It does not rewrite Git history.** Infected history is only reported.
- Files over 5 MB are listed as not checked.

## Where files are kept

| | Mac | Windows | Linux |
|---|---|---|---|
| Saved originals | `~/Library/Application Support/configlantern` | `%AppData%\configlantern` | `~/.config/configlantern` |
| Reports | `~/ConfigLantern Reports` | `%UserProfile%\ConfigLantern Reports` | `~/ConfigLantern Reports` |

If you cleaned files with an earlier version, called PolinRider Scanner, saved originals stay in its `polinrider-scanner` folder. Undo still works. To move old commit hooks to the new program, run `hooks install` again.

To uninstall, turn off the commit scan in your repos, then delete the program and these folders.

## Support the project

- **Star it:** sign in to GitHub and click **Star** at the top right of this page. Stars help other developers find the scanner.
- **Get updates:** click **Watch**, then **Custom** and **Releases**.
- **Report a problem:** open an issue with your system, the version (`configlantern version`) and what happened. Remove private paths first, and never attach real malware.
- **Share it** with teams that use Next.js, Tailwind, PostCSS or ESLint. Their config files are common targets.

## Development

`go test ./...` uses harmless look-alikes, never real malware. Known markers are in `internal/rules/signatures.go`, encoded so that antivirus tools do not flag this program.

This project is not connected to OpenSourceMalware, whose research it uses.

## Other tools

[meSingh/polinrider-scanner](https://github.com/meSingh/polinrider-scanner) is a separate project. According to its guide, it also checks running programs, startup items and whole GitHub organizations.

## License

[MIT](LICENSE)
