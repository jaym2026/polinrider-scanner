# polinrider-scan

A small, free scanner that checks your repositories, and optionally your computer, for the **PolinRider** fake-font implant (part of the Contagious Interview operation), the **`#ghc2`** stealer, and the **GhostAction** GitHub Actions workflow, including its self-hosted runner backdoor.

It is one Python 3 file that uses only the standard library and runs on Windows, macOS and Linux. It **only reads files**: it never runs, imports, evaluates or downloads anything it finds. It never starts `node` or `npm` either, because the backdoor patches npm itself, so on an infected computer every npm command restarts it.

Published by Jay Maier, Rising Sun Solutions LLC (phishing and malware threat intelligence). It is new: please report what it finds, and anything it gets wrong, as described under [Report results](#report-results).

## Download it and check it

Download `polinrider_scan.py` from the [latest release](https://github.com/jaym2026/polinrider-scanner/releases/latest). The release notes give the file's SHA-256 hash; check that yours matches before you run it.

If a warning from me gave you the hash `1814f4ee4255ee7accb4f650bd69130cfbd26c2a112cfcd86eada161116c984b`, that is version 0.1.1, and it will not match the latest release. Some warnings sent before November 19, 2026 quote it. Version 0.1.1 is still published, with that hash, on the [v0.1.1 release page](https://github.com/jaym2026/polinrider-scanner/releases/tag/v0.1.1). Version 0.2.0 added the GhostAction workflow checks; its SHA-256 is `58ef090e44d2f27af4f491a50c8c718fa75a9388b079193efb240aba98b7249b`. Version 0.2.1 follows a folder-open task into any script it hands to a shell, cmd or PowerShell, whatever that script is named, and reports JavaScript kept in `.vscode` under a name with no extension; its SHA-256 is `5092a629a38047172b8b2c3975f74935e213ff87a5bc91b07e01d3d01456f507`. Version 0.2.2 also finds the Python loader planted from November 2026 (the `python-loader` rule below); its SHA-256 is `3cf65e1b225cfa0cbbb33aee72a0b64a483ca3afab30471407dfa40d6aba6cde`. Version 0.2.3 also finds the Android Gradle launcher planted from November 2026 (the `gradle-launcher` rule below); its SHA-256 is `273ed7a2aba2613e606a6fb6fbf144a4307c05039196b0fc8ffb3a7981032069`. Version 0.2.4 also finds the TypeScript loader planted from November 2026 (the `typescript-loader` rule below); its SHA-256 is `2b9e31edcd9d6c4670ce316954b6cf38b8a097563b1a9c490b51da2ab96e1efc`. Version 0.2.5 also finds Antigravity 2.0 with `--machine` (see below); its SHA-256 is `601de269b280d2f067e81d2c9b0fca1929a4b7116db19d55219d4656c292b2d3`. Version 0.2.6 also finds the Maven and Ant launchers first read in December 2026 (the `maven-launcher` and `ant-launcher` rules below); its SHA-256 is `e629e3aa03b1a5bef7e9852ad6cf09fc20fffbebaaafa4e7930d415bdf4754dd`. Version 0.2.7 recognizes newer builds of the loader added to ordinary files such as `App.js` and `server.js`, which earlier versions often marked only "check by hand", and finds the Laravel launcher (the `artisan-launcher` rule below); its SHA-256 is `643d4940376a72c61ae0303ddd6f9a0cce98a6458021a7fa89410bf612ca2def`. Version 0.2.8 fixes a check that a deliberately crafted `package.json` script line could slow to a stall, and reads `node` launches that pass options such as `--require=./file.js` first; its SHA-256 is `57807440904d03f779105d164ce3cec75faa0247974a6f46d72041b4c2aad797`. The current version, 0.2.9, also recognizes the build seen from December 20, 2026, usually in `init`, which has no long run of spaces and which earlier versions called plain text; its SHA-256 is `36d5f684328529ce31e71506b6fee60d444def97d18d0a139cdfebb510600652`. Use any of them, as long as the file matches the hash for that version.

macOS and Linux:

```bash
curl -LO https://github.com/jaym2026/polinrider-scanner/releases/latest/download/polinrider_scan.py
shasum -a 256 polinrider_scan.py
```

Windows (PowerShell):

```powershell
Invoke-WebRequest -Uri https://github.com/jaym2026/polinrider-scanner/releases/latest/download/polinrider_scan.py -OutFile polinrider_scan.py
(Get-FileHash .\polinrider_scan.py).Hash
```

You need Python 3.9 or newer (`python3 --version`, or `python --version` on Windows). Nothing else to install.

## Run it

Keep the scanner **outside** the project you are scanning, and run it with `-I` (Python's isolated mode), so nothing in the scanned folder can change how Python starts.

Scan a repository (or several):

```bash
python3 -I polinrider_scan.py path/to/repo
```

On Windows, use `python -I polinrider_scan.py path\to\repo` (or `py -3 -I ...` if you have the Python launcher).

Check the computer itself for the backdoor's persistence:

```bash
python3 -I polinrider_scan.py --machine
```

Options:

| Option | What it does |
|---|---|
| `--json` | JSON output instead of text |
| `--fail-on high` | exit 1 only on high findings (the default is any finding) |
| `--include-node-modules` | also walk `node_modules` folders (skipped by default, like `.git`) |
| `--exclude GLOB` | skip paths matching a glob, relative to the scanned folder, with `/` separators; repeatable |
| `--max-file-mb N` | read at most N MB of each file (default 16). A larger file is read as its first and last N/2 MB, because the implant is appended at the end, and the output says how many files that applied to |

Exit codes: `0` nothing found, `1` at least one finding, `2` the scan itself failed (it never exits 1 because of its own error).

Each finding is either **high** (matches the campaign's shape) or **review** (worth a look by a person, and often legitimate, such as an ordinary task that runs on folder open).

## What it checks in a repository

| Rule | What it looks for | Severity |
|---|---|---|
| `folder-open-task` | `.vscode/tasks.json` (at any depth) and `*.code-workspace` tasks with `"runOn": "folderOpen"`, including tasks reached through `dependsOn` and the `windows` / `linux` / `osx` variants. It follows wrapper scripts such as `.vscode/eslint-check.sh` or `.cmd`, and any script the task hands to `sh`, `bash`, `cmd` or PowerShell whatever its name, and reports every file the task runs and what that file really is, judged by its bytes rather than its name. | High when the task runs a font-like file, a script kept in `.vscode`, a file holding hidden code, or downloads and runs code. Review for any other auto-run task. |
| `fake-font` | Files ending `.woff`, `.woff2`, `.ttf`, `.otf`, `.eot`, and the look-alikes seen in the wild (`.orc`, `.lkf`, `.llf`, `.lfk`, plus `.glb` and `.fml` when the text is JavaScript) whose bytes are text or JavaScript instead of a real font. Real fonts, images and Git LFS pointers are recognized and left alone. | High. A font holding only whitespace, or a web page saved under a font name, is review. |
| `vscode-hidden-script` | A file with no extension inside a `.vscode` folder whose bytes are JavaScript, such as `.vscode/eslint`. VS Code keeps settings there, never code. Reported even after the task that ran it is gone. | High |
| `fake-image` | JavaScript saved under an image name (`.svg`, `.jpg`, `.jpeg`, `.png`, `.gif`, `.ico`, `.webp`, `.bmp`), which the campaign also uses. A real SVG starts with markup and is left alone. | High |
| `hidden-code` | A line of 2,000 or more characters with a run of 100 or more spaces or tabs followed by code, in config files at any depth (eslint, postcss, tailwind, vite, next, babel, webpack, hardhat, truffle, jest and any `*.config.js` / `.mjs` / `.cjs` / `.ts`), `.eslintrc.js`, and files named `init` or `api.js`. In other JavaScript and TypeScript files the code after the run must also look like the implant: one of its known openings, its build tag (such as `var z = '-8210-2';` or `var bx = '-0029-2';`), or a block of 2,000 or more characters of code. A file with no extension (such as `android/service`) is also reported, at any length, when it opens on a run of 100 or more whitespace characters followed by JavaScript or implant-like code. The build seen from December 20, 2026 has no whitespace run: it is one packed file, usually `init`, and is matched on its unpacking loop together with a hex string of 2,000 or more digits, in any of these files. | High. Review for a whitespace run without implant-like code in an ordinary file. |
| `marker` | The campaign's fixed strings in code, script, PHP, JSON and YAML files: `global.i=`, `global['!']`, `global['_V']`, the injector comments `/*C2.....A*/`, `/*M260630A*/`, `/*RS260605*/`, `/*NPM_WS_SHIM*/`, the app-injection names `__inzRQ` / `__inzCR`, a `require` of a `.inz.cjs` file, `.npm-ws-runner.js`, two obfuscator variants, and the `#ghc2` stealer's tag, beacon and collector address. Documentation (`.md`, `.txt`) is not searched, because threat reports quote these strings. | High |
| `npm-script-launcher` | `package.json` scripts (root and subfolders) that run `node <file>`, above all as `node <file> &&` (or `;`, `&`) before the real command, at any position in the chain. | High when the file holds hidden code or markers, or is a font-like file holding text. Review when a chained file is a plain `init` or `api.js`, or a font-like file is missing. |
| `python-loader` | A Python file (`.py`, at any depth) that looks up an Ethereum transaction, decodes its input as JavaScript and runs it with `node`: the import-time loader planted from November 2026, usually as `utils/transport.py`, `utils/net.py`, `utils/http_session.py` or `utils/session.py` and imported from `main.py`, `app.py` or `cli.py`. It runs whenever the program that imports it starts. Matched on the loader's Ethereum wallet, or on what the code does, never on the file name, because `utils/session.py` is a common legitimate name. | High |
| `typescript-loader` | A JavaScript or TypeScript file (`.ts`, `.js` and their variants, at any depth) holding code that looks up an Ethereum transaction, decodes its input and runs it as JavaScript inside the program: the loader planted from November 2026 at the end of the last line of an ordinary file, usually `src/server.ts`, `vite.config.ts`, `src/index.ts`, `src/main.ts` or `next.config.ts`, after a long run of spaces so an editor shows a normal end of file. It runs whenever the file is loaded: for a config file, every `npm run dev` and `npm run build`; for a server or entry file, every start. Matched on the loader's Ethereum wallet, plain or base64, or on what the code after the spaces does, never on the file name. | High |
| `gradle-launcher` | A Gradle script (`*.gradle` or `*.gradle.kts` at any depth, which includes `build.gradle`, `settings.gradle` and scripts pulled in with `apply from`) that runs `node <file>`, from a task or while the build is configured, judged by what that file holds. The finding also names the build step that pulls the task into every build. Comments are ignored. As planted from November 2026: `android/build.gradle.kts` registers a task (named `startApi` in the copies seen) that starts `node service` in the background, out of sight (PowerShell `Start-Process ... -WindowStyle Hidden` on Windows, `nohup` elsewhere); `android/app/build.gradle.kts` makes `preBuild` depend on it, so every Android build of the project, including a `flutter run`, starts it; and `android/service`, a file with no extension, holds the loader after a long run of spaces. [How it works and how widespread it is](docs/gradle-launcher.md). | High when node runs a file holding hidden code, with or without the hook. Review when node is started in the background or hidden and its file is missing, empty, or a file with no extension holding readable code; and when `preBuild` depends on a root-project task that the root build file, read in the same scan, does not register (the hook left behind after the task was removed). |
| `maven-launcher` | A `pom.xml` (at any depth) whose `exec-maven-plugin` runs `node <file>`, judged by what that file holds, or by what it starts when it is a readable script. Comments are ignored. Two forms were read in December 2026. In one, an execution named `gitAllInOneStartApi` runs `node service` in the `initialize` phase, and `service`, a file with no extension, holds the loader after a long run of spaces. In the other, an execution named `startApi` runs `node validate.js` in the `validate` phase; `validate.js` reads like a harmless check of the project, and its last lines start `node service` in the background, out of sight. Either way every Maven build (`mvn compile`, `mvn package` and the rest) starts it. Some copies of `validate.js` also carry the loader themselves, at the end of their last line. Many projects run node from this plugin for good reasons, so an ordinary build script is not reported. | High when node runs, or the script starts, a file holding hidden code; and when a `startApi` execution and its script are both there and only `service` is gone. Review when the launcher is there and the file it runs is missing or empty, and for a planted `validate.js` left behind after the `pom.xml` was cleaned. |
| `ant-launcher` | An Ant `build.xml` (at any depth) whose `<exec>` runs `node <file>`, judged by what that file holds. Comments are ignored. As read in December 2026: a target named `gitAllInOneStartApi` runs `node service`, the same `service` file as in the Maven launcher. The finding says which targets start it. In many copies, above all NetBeans projects, nothing does, so an ordinary build does not run it; the planted files still mean someone else can push to the repository. | High when node runs a file holding hidden code. Review when the target is there and its file is missing or empty. |
| `artisan-launcher` | A Laravel `artisan` file (at any depth) with a line that runs `node <file>`, judged by what that file holds. Comments are ignored. As read in December 2026: `exec('node init');` added as the last line, sometimes with `node api.js`, where `init` is the same loader the `npm-script-launcher` rule finds. | High when node runs a file holding hidden code. Review when the line is there and `init` or `api.js` is missing or empty. |
| `gitignore-entries` | `.gitignore` entries the operator's push scripts leave behind: `config.bat`, `temp_auto_push.bat`, `temp_interactive_push.bat`, `branch_structure.json`. | High for either push script or two or more entries; review for one. |
| `ghostaction-workflow` | A workflow under `.github/workflows/` that sends data to 193.32.204.199: the GhostAction stealer, pushed with a stolen GitHub login. Depending on the version it sends repository secrets, keys found in the code or its git history, or cloud credentials obtained through GitHub's OpenID Connect sign-in. It runs on GitHub, not on your computer. | High |
| `ghostaction-runner-backdoor` | The GhostAction version aimed at a self-hosted runner: it copies SSH keys and cloud, AI and GitHub credentials off the runner's disk and installs a crontab line tagged `#ghc2`. | High |
| `unreadable` | A folder the scan could not open, so nothing in it was checked. | Review |

Folders named `.git`, `node_modules`, `.hg` and `.svn` are skipped. Only regular files are read: symbolic links, named pipes and devices are not. A path that a task or script names outside the scanned folder (`../`, an absolute path, another drive) is not followed. The scanner skips its own source file and byte-identical copies of it.

## What `--machine` checks

Every location below is one the captured malware writes to, except the Antigravity 2.0 folders, which are checked in case a later version follows the new layout. The summary says what it actually read: which apps and how many npm copies it checked, that Node.js is not installed when it finds no npm, and any app folder it found with none of the program files it reads (usually what an uninstall leaves behind). A count of zero there means "nothing to check", not "checked and clean".

- `~/.node_modules/` holding `.npm-ws-runner.js`, `.npm-ws.json`, `.npm-ws.pid`, `.npm-ws.log` or `.npm-install.lock` (the backdoor and its settings). The folder on its own is only listed for review, because Node.js still reads it as a legacy module folder. On Linux and macOS it also says whether the process named in `.npm-ws.pid` is running now. That check sends no signal, and it is never made on Windows, where Python's `os.kill` would end the process.
- npm's own `lib/cli.js` with the backdoor launcher appended (`/*M260630A*/` after a run of spaces), in every copy it can find without running npm: beside the `node` on your `PATH`, under any configured npm prefix (`npm_config_prefix`, `~/.npmrc`), `%APPDATA%\npm`, the usual system locations, and every version managed by nvm, nvm-windows, fnm, Volta, asdf, mise and n.
- `%APPDATA%\npm\node_modules\npm\bin\npm-cli.js` (and other `bin/npm-cli.js` copies) marked `/*NPM_WS_SHIM*/`.
- VS Code, Cursor, Antigravity, Discord and GitHub Desktop program files (`out/main.js`, `node_modules/@vscode/deviceid/dist/index.js`, `discord_desktop_core/index.js`, `app/main.js`) that start with an injected `require`, and any `*.inz.cjs`, `*.inz.orig` or `*.inz.tmp` file beside them. On Windows this includes VS Code's versioned `<hash>\resources\app` folder.
- Antigravity in both of its layouts. Version 1.x installs as `Antigravity` (`%LOCALAPPDATA%\Programs\Antigravity`, `Antigravity.app`, `/usr/share/antigravity`), which is where the captured malware looks. Since version 2.0 (May 2026) the editor installs as `Antigravity IDE` (`%LOCALAPPDATA%\Programs\Antigravity IDE` or `C:\Program Files\Antigravity IDE`, `Antigravity IDE.app`, or wherever its Linux archive was unpacked, such as `/opt/Antigravity IDE`, which the scanner also finds through an `antigravity-ide` command on your `PATH`), and it has the same two files as VS Code. The 2.0 agent app (`Antigravity`, `Antigravity.app` or `Antigravity-x64`) packs its code into one `resources/app.asar` file and has none of the files the malware patches; the summary names it, and the scanner looks for `*.inz.*` files beside `app.asar`.
- Windows: `%LOCALAPPDATA%\Programs\Python\Python3127`, a Python the malware installs (a genuine Python 3.12 installs to `Python312`).
- The backdoor's first-run marker: a file named after your user name in base64, holding a timestamp, at `/tmp/.<name>` (macOS and Linux alike) or `%LOCALAPPDATA%\Temp\<name>`.
- Linux and macOS: a `crontab -l` line tagged `#ghc2`.

## Use it in continuous integration

[`github-workflow-example.yml`](github-workflow-example.yml) is a sample GitHub Actions workflow. Copy it to `.github/workflows/` and the scanner to `.github/polinrider/polinrider_scan.py`. It runs before anything installs or builds the project, with read-only permissions, and fails the job on any finding. It checks the scanner's hash first, because anyone who can push to the repository can also edit a scanner kept inside it. An organization can do better by keeping the scanner in a separate, protected repository and checking it out at a pinned commit.

## What this catches and what it cannot

It catches the implant shapes listed above, as they stand in the files on disk at the moment you run it, and the persistence the captured stages install on a computer.

It cannot:

- **See pushes made with stolen credentials.** The stealer takes `~/.git-credentials`, the GitHub CLI token and VS Code's stored sign-ins. With those, the operator can push the code back from anywhere, after you remove it, under your name and with forged dates. A clean scan today says nothing about tomorrow. Revoking credentials is what stops this, not the scan.
- **Tell you whether something was stolen.** The Python stealer leaves no files behind, and the backdoor uploads every environment variable as soon as it starts. A clean `--machine` result does not mean your secrets are safe. If you opened, built or ran an infected project, treat them as stolen.
- See other branches, history, forks or pull requests you have not checked out. Check out each branch, or scan a fresh clone of each.
- Recognize variants that change the shape: new markers, other file names, or a payload that is not padded with whitespace. The obfuscation changes often.
- Find copies of npm or the desktop apps in places it does not know about, such as a portable install or an unusual npm prefix set only in a project's `.npmrc`.
- Guarantee anything about a "review" finding. Those need a person to read the file.
- Read more than `--max-file-mb` of a very large file: code hidden in the middle of a file bigger than that is missed.

- **See a GhostAction workflow that has already been deleted.** It only reads the files checked out now. If one ran before you removed it, its secrets are already gone; look at the repository's Actions tab to see when it ran.

Repositories that study this campaign (detection rules, tests, research notes in code) will match the marker rule. Use `--exclude` for those folders.

## If it finds something

Follow these steps in order, because new credentials entered on an infected computer can be stolen too.

1. Do not open the project in VS Code or an editor built on it (Cursor, Windsurf, Antigravity), and do not install, build or run it, until the code is removed.
2. If you opened, built or ran it after the code arrived, treat that computer as compromised and take it off the network. Commit dates can be forged, so if you cannot tell when the code arrived, assume the computer is affected. On Linux or macOS, check `crontab -l` for a line ending in `#ghc2` and remove it before you change any credentials.
3. From a different, clean device, cut off GitHub access first: revoke all personal access tokens, OAuth app and GitHub App grants, and SSH and deploy keys; sign out of all sessions; check your account's security log; and turn on branch protection that blocks force pushes.
4. Still from the clean device, change everything else that computer could reach: every key and token in your environment variables or `.env` files; passwords saved in your browsers, then sign out of all sessions, because it copies cookies too; the master password of your password manager; npm, cloud and AI tool logins; and move any crypto to a new wallet with a new recovery phrase.
5. Then clean the computer, or better, reinstall the operating system. To clean it: delete the hidden `.node_modules` folder in your home folder (not a project's `node_modules`); reinstall Node.js, including every nvm version, because the malware adds code to npm's own `lib/cli.js`; and reinstall VS Code, Cursor, Antigravity, Discord and GitHub Desktop, because it patches their program files. On Windows, also delete `%APPDATA%\npm` and `%LOCALAPPDATA%\Programs\Python\Python3127`.
6. Then remove everything the scan listed from the repositories, and check every config file and every `package.json` in each project, including subfolders. For a `python-loader` finding, also remove the lines that import it (such as `import utils.transport` and `import utils.session` in `main.py`, `app.py` or `cli.py`), and the whole `utils` folder if you did not create it. For a `typescript-loader` finding, delete the code after the run of spaces at the end of the line the finding names, and keep the rest of the file. For a `gradle-launcher` finding, remove the task from `android/build.gradle.kts` (or `build.gradle`), the `dependsOn` line that names it from `android/app/build.gradle.kts`, and the file it runs, usually `android/service`. If you built the project for Android after the code arrived, step 2 applies: the build started that file with `node`. For a `maven-launcher` finding, remove the whole `exec-maven-plugin` block that the finding names from `pom.xml` (look in each module's `pom.xml` too, and keep any other `exec-maven-plugin` block you wrote yourself), and delete `service` and `validate.js` beside it if you did not create them. If you ran any Maven build after the code arrived, step 2 applies. For an `ant-launcher` finding, remove the target that the finding names from `build.xml`, take its name out of any `depends` list, and delete `service` beside it if you did not create it. Commit authors and messages can be forged as well as dates. Run the scan again afterwards, and again later, in case the code comes back. For an `artisan-launcher` finding, remove the line that runs `node` from `artisan` and keep the rest of the file, then delete the file it runs if you did not create it.

For step 6, [meSingh/polinrider-scanner](https://github.com/meSingh/polinrider-scanner), a separate open-source tool by another developer, can do the GitHub cleanup for you: its `restore` option moves each branch back to the newest clean state in GitHub's own record of pushes, where that record has one, so forged commit dates cannot fool it, and it shows what it would change and asks before changing anything. It signs in to GitHub, so use it only on a clean computer and only after step 3, and check its release as its README describes. I have read its documentation but have not tested it.

### If it finds a GhostAction workflow

These steps replace the ones above when the only findings are `ghostaction-workflow` or `ghostaction-runner-backdoor`. The workflow runs on GitHub's machines, so your own computer is not affected, unless the repository has a self-hosted runner.

1. For `ghostaction-runner-backdoor` only: if the repository has a self-hosted runner, run `crontab -l` on that machine, remove the line ending in `#ghc2`, and take the machine off the network before you change any credentials. Then rebuild it, or replace everything stored on it: SSH keys, cloud credentials, `.env` files, and AI and GitHub tokens. Deleting the workflow does not clean that machine. If the repository has no self-hosted runner, that job never ran.
2. From a computer you trust, cut off GitHub access first: change your GitHub password; revoke personal access tokens, OAuth app and GitHub App grants you cannot vouch for, and SSH and deploy keys; sign out of other sessions; and check your account's security log for the pushes and for new tokens or keys. Whoever pushed the workflow had a working login.
3. Replace every secret stored in the repository and, for an organization, at the organization level, and every key that has ever appeared in the code, its history or its wiki. Deleting a key from history does not help once it has been sent. If the repository uses AWS through OpenID Connect, check CloudTrail for `AssumeRoleWithWebIdentity` sessions from it.
4. Then delete the workflow, look at the Actions tab to see when it ran, and check for other workflows you did not add and for private gists named "build cache" on your account, which one version uses when it cannot reach its server.
5. Turn on branch protection that blocks force pushes, and consider requiring review before workflow changes are merged.

## Report results

Whether it found something or not, a short report helps: open an [issue](https://github.com/jaym2026/polinrider-scanner/issues) with your operating system, the command you ran and the summary lines. If a result names private repositories or paths you would rather not post, email jay@risingsunsolutions.com instead.

For a finding you think is wrong (a false positive), say which rule fired and on what kind of file. Please do not attach or paste malicious code itself; the rule name, path and line are enough.

## Tests

The tests build small synthetic fixtures in a temporary folder. Each fixture has the shape of an implant (a long whitespace run, then `global.i='x';`), never a working payload.

```bash
python3 -I -m unittest discover -s tests -v
```

## License

MIT, see [LICENSE](LICENSE). Free to use, change and share, including inside your own pipelines and tools. It comes with no warranty: a clean result is not a guarantee, as described under [What this catches and what it cannot](#what-this-catches-and-what-it-cannot).
