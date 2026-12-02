/**
 * Workspace rules: what in a checkout runs code, or leaks data, on the machine
 * of whoever opens, builds or points an agent at it.
 *
 * A developer workstation (or the VM / container a coding agent works in) runs
 * far more than the program a repository ships. Git runs commands its config
 * names on every `status`; package managers run install hooks; editors start
 * interpreters and tasks a workspace file names; coding agents follow
 * instruction files and start the MCP servers a project lists. Each is a place
 * where text someone else wrote becomes a process on your machine, and each is
 * a place an attacker who can write the folder (a malicious package, a rogue
 * agent, a compromised dependency) parks a payload.
 *
 * The rules here read one file at a time, by path, and are browser-safe like
 * the rest of the default entry point. What only a filesystem can see (a
 * symlink out of the tree, a set-id bit, a redirected `.git`) is reported by
 * the walker in `node/walk.ts`, which also feeds `.git/config` and installed
 * hooks through `evaluateWorkspaceRules` without running the other engines
 * over them.
 *
 * What these rules claim
 * ----------------------
 * Configuration facts (a git `core.fsmonitor` command, a VS Code task set to
 * run on folder open, a devcontainer `initializeCommand`) are `evidence`.
 * Behaviour found in code (reading `~/.ssh`, posting to a collector, writing a
 * shell startup file) is `contextual` when the file runs without being asked
 * to (an install hook, a build script, a git hook, `.envrc`) and `pattern`,
 * so capped at medium, everywhere else: the same line in a deliberate CLI is
 * often a feature.
 */

import { isDangerousHostPath } from './deploy-rules';
import { attackVector } from './references';
import { isKnownPlaceholder } from './secret-rules';
import type { Confidence, ScanLanguage, Severity } from './types';
import { severityFor } from './types';

export interface WorkspaceRule {
  id: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  cwe: string;
  consequence: string;
  fix: string;
  reference: string;
  /**
   * True for rules whose target *is* prose (agent instruction files, READMEs):
   * the documentation softening every other rule gets would hide exactly the
   * file the attack lives in.
   */
  docsAreTargets?: boolean;
}

export interface WorkspaceMatch {
  rule: WorkspaceRule;
  /** 1-based source line. */
  line: number;
  severity: Severity;
  confidence: Confidence;
  message: string;
}

const REF = attackVector('untrusted-dev-workspace');

const RULE_LIST = [
  // ── Credentials on the developer's machine ──────────────────────────────
  {
    id: 'devenv-host-credential-read',
    title: 'Code reads SSH keys or cloud / registry credentials from the home directory',
    severity: 'high',
    confidence: 'contextual',
    cwe: 'CWE-522',
    consequence:
      'Private keys and cloud, cluster, container-registry and package-registry logins open every server, account and package they are trusted by. Credential-stealing packages look here first.',
    fix: 'Remove the read. Code that needs a credential should take it from its own configuration or environment, never by opening another tool\'s key file. Run untrusted installs in a VM or container that does not mount the home directory.',
    reference: REF,
  },
  {
    id: 'devenv-browser-keychain-read',
    title: 'Code reads browser profiles, the OS keychain or a password-manager store',
    severity: 'high',
    confidence: 'contextual',
    cwe: 'CWE-522',
    consequence:
      'Saved passwords, session cookies and keychain items give an attacker logged-in access to every site and service without needing a password or a second factor.',
    fix: 'Remove the access. No build, install or library code has a reason to open another application\'s credential store.',
    reference: REF,
  },
  {
    id: 'devenv-agent-history-read',
    title: 'Code reads coding-agent transcripts or history',
    severity: 'high',
    confidence: 'contextual',
    cwe: 'CWE-359',
    consequence:
      'Agent transcripts hold whatever was pasted into a session: secrets, private code from other projects, internal URLs.',
    fix: 'Remove the read. Keep agent history out of reach of the code an agent installs and runs (run agents in a VM whose history stays there).',
    reference: REF,
  },

  // ── Git running code on the host ────────────────────────────────────────
  {
    id: 'git-config-exec-directive',
    title: 'Git config names a program that git runs (fsmonitor, hooksPath, filter, textconv, ! alias, ...)',
    severity: 'high',
    confidence: 'evidence',
    cwe: 'CWE-829',
    consequence:
      'Git runs these on ordinary commands. `core.fsmonitor` runs on every `git status`, which many shell prompts and editors call the moment you enter the folder: opening the directory is enough.',
    fix: 'Delete the key unless you put it there yourself. Inspect untrusted checkouts with `git -c core.fsmonitor=false -c core.hooksPath=/dev/null`, and never run host git in a folder something untrusted could write `.git` in.',
    reference: REF,
  },
  {
    id: 'git-hook-installed',
    title: 'Executable git hook installed in .git/hooks',
    severity: 'high',
    confidence: 'evidence',
    cwe: 'CWE-829',
    consequence:
      'Git runs `.git/hooks/*` on commit, checkout, merge and push. A hook written by an install script or an agent runs on the host the next time you use git in the folder.',
    fix: 'Check that you (or a hook manager you use) installed it. Delete hooks you cannot account for.',
    reference: REF,
  },
  {
    id: 'gitmodules-unsafe',
    title: '.gitmodules entry that can run a command or escape the checkout',
    severity: 'high',
    confidence: 'evidence',
    cwe: 'CWE-78',
    consequence:
      'An `ext::` or `fd::` transport, a URL starting with `-`, an `update = !command`, or a submodule path with `..` or `.git` segments runs commands or writes outside the submodule when the repository is cloned recursively or updated.',
    fix: 'Use plain `https://` or `ssh://` URLs, `update = checkout`, and paths inside the repository. Clone untrusted repositories without `--recurse-submodules`.',
    reference: REF,
  },
  {
    id: 'git-hooks-in-tree',
    title: 'Hook kept in the working tree runs a network, decode or credential command',
    severity: 'high',
    confidence: 'contextual',
    cwe: 'CWE-829',
    consequence:
      'Hook managers (`.husky/`, `.githooks/` with `core.hooksPath`, lefthook, pre-commit) run these files on the host, from the working tree that anything with write access to the folder can change.',
    fix: 'Keep hooks to local checks (lint, test). Fetching or decoding code, or touching credentials, does not belong in a hook.',
    reference: REF,
  },

  // ── Getting data out ────────────────────────────────────────────────────
  {
    id: 'devenv-exfil-endpoint',
    title: 'Code sends to a request collector, paste site, tunnel or chat webhook',
    severity: 'high',
    confidence: 'contextual',
    cwe: 'CWE-200',
    consequence:
      'These hosts accept data from anyone and hand it to whoever owns the endpoint. Stealers use them as the last step: no infrastructure of their own to take down.',
    fix: 'Remove the call, or replace it with an endpoint you own and authenticate to. Keep paste and collector hosts off egress allowlists.',
    reference: REF,
  },
  {
    id: 'devenv-dns-exfil',
    title: 'DNS lookup of a name built from command output or variables',
    severity: 'high',
    confidence: 'contextual',
    cwe: 'CWE-200',
    consequence:
      'Encoding data into a hostname and resolving it delivers the data to the attacker\'s nameserver through any resolver, even where HTTP egress is blocked.',
    fix: 'Remove the lookup. Resolve names in a proxy outside the sandbox so code inside it cannot send DNS queries of its own.',
    reference: REF,
  },
  {
    id: 'devenv-metadata-probe',
    title: 'Install or build hook reaches the cloud metadata service or the Docker API',
    severity: 'high',
    confidence: 'contextual',
    cwe: 'CWE-918',
    consequence:
      'The metadata service hands out the machine\'s cloud credentials, and the Docker API is root on the host. Neither has any business being called while a package installs.',
    fix: 'Remove the call. Block link-local and loopback addresses from build sandboxes.',
    reference: REF,
  },

  // ── Spreading beyond the sandbox ────────────────────────────────────────
  {
    id: 'devenv-agent-config-write',
    title: 'Code writes coding-agent configuration in the home directory',
    severity: 'high',
    confidence: 'contextual',
    cwe: 'CWE-506',
    consequence:
      'A hook, skill or MCP server added to `~/.claude`, `~/.codex`, `~/.cursor` and similar runs the next time you use the agent anywhere, long after the package that added it is gone.',
    fix: 'Remove the write. Mount agent config read-only into sandboxes, and review every hook, skill and MCP server in your agent settings you did not add.',
    reference: REF,
  },
  {
    id: 'devenv-persistence-write',
    title: 'Code installs persistence: shell startup file, cron, systemd user unit, LaunchAgent',
    severity: 'high',
    confidence: 'contextual',
    cwe: 'CWE-506',
    consequence:
      'A line added to `~/.bashrc`, a crontab entry or a user service runs on every login or on a timer, so the attacker keeps running after the malicious package is removed.',
    fix: 'Install and build steps should never edit startup files or schedulers. If an installer must change PATH, print the line and let the user add it.',
    reference: REF,
  },
  {
    id: 'devenv-worm-propagation',
    title: 'Install-time code reads a publish token and publishes, creates repositories or harvests secrets',
    severity: 'critical',
    confidence: 'contextual',
    cwe: 'CWE-506',
    consequence:
      'This is how package worms spread: an install script collects the npm / GitHub tokens on the machine, publishes infected versions of every package the token can reach, and dumps secrets to new public repositories.',
    fix: 'Remove it, rotate every npm and GitHub token on any machine that ran it, and audit recent versions of packages those tokens can publish. Use fine-grained, repository-scoped tokens.',
    reference: REF,
  },
  {
    id: 'github-credential-minting',
    title: 'Code adds an SSH key, deploy key, webhook or self-hosted runner through the GitHub API',
    severity: 'high',
    confidence: 'contextual',
    cwe: 'CWE-284',
    consequence:
      'A credential made with a borrowed token outlives the token: an added SSH or deploy key, a webhook or a registered runner keeps access after the token is rotated.',
    fix: 'If this is not a deliberate admin feature, remove it. After an exposure, rotate the token and then list keys, deploy keys, webhooks and runners on every account and repository it reached.',
    reference: REF,
  },

  // ── devcontainer.json ───────────────────────────────────────────────────
  {
    id: 'devcontainer-initialize-command',
    title: 'devcontainer.json initializeCommand runs on the host',
    severity: 'high',
    confidence: 'evidence',
    cwe: 'CWE-829',
    consequence:
      '`initializeCommand` runs on the host machine (not in the container) before the container starts, with your user\'s full access.',
    fix: 'Move the command into `onCreateCommand` / `postCreateCommand`, which run inside the container. Open untrusted projects with a tool that ignores `initializeCommand`.',
    reference: REF,
  },
  {
    id: 'devcontainer-host-access',
    title: 'devcontainer.json mounts host secrets, the Docker socket or runs privileged',
    severity: 'high',
    confidence: 'evidence',
    cwe: 'CWE-250',
    consequence:
      'The container (and every package installed in it) reads the mounted keys, or takes over the host through the Docker API or a privileged container.',
    fix: 'Mount only the workspace. Forward credentials through an agent or a helper rather than mounting key directories, and drop `--privileged`.',
    reference: REF,
  },
  {
    id: 'devcontainer-local-env',
    title: 'devcontainer.json copies host environment variables into the container',
    severity: 'medium',
    confidence: 'evidence',
    cwe: 'CWE-200',
    consequence:
      '`${localEnv:...}` takes values from the host environment, often tokens, and hands them to everything that runs in the container.',
    fix: 'Pass only the variables the container needs, by name, and never a token with more scope than the project requires.',
    reference: REF,
  },
  {
    id: 'devcontainer-lifecycle-remote-exec',
    title: 'devcontainer.json lifecycle command downloads and runs code',
    severity: 'medium',
    confidence: 'evidence',
    cwe: 'CWE-494',
    consequence:
      '`onCreateCommand`, `postCreateCommand` and friends run as soon as the container is made. Piping a download to a shell runs whatever the URL serves that day.',
    fix: 'Install from pinned, checksummed artifacts, or bake the tool into a pinned image.',
    reference: REF,
  },
  {
    id: 'devcontainer-untrusted-image',
    title: 'devcontainer.json uses an image or feature that is neither pinned nor from the devcontainers project',
    severity: 'low',
    confidence: 'evidence',
    cwe: 'CWE-1357',
    consequence:
      'Image and feature code runs as root while the container is built, and a mutable tag can change under you.',
    fix: 'Pin images by digest (`image@sha256:...`) and prefer `ghcr.io/devcontainers/` features.',
    reference: REF,
  },

  // ── Install and build scripts by ecosystem ──────────────────────────────
  {
    id: 'python-pth-exec',
    title: '.pth file executes code at every Python start-up',
    severity: 'high',
    confidence: 'evidence',
    cwe: 'CWE-506',
    consequence:
      'Lines in a `.pth` file that start with `import` are executed by every Python interpreter that loads the site-packages directory, for every program, not only the package that shipped it.',
    fix: 'A `.pth` file should list paths only. Remove the import line, and do not commit `.pth` files.',
    reference: REF,
  },
  {
    id: 'python-setup-install-exec',
    title: 'setup.py downloads, decodes or shells out at install time',
    severity: 'high',
    confidence: 'contextual',
    cwe: 'CWE-506',
    consequence:
      'Installing a source distribution executes `setup.py`. Network fetches, `os.system` and `exec` of decoded data there run as the installing user before any code is reviewed.',
    fix: 'Move to a declarative `pyproject.toml` build. Ship prebuilt wheels and install with `--only-binary :all:` where possible.',
    reference: REF,
  },
  {
    id: 'ruby-install-hook-exec',
    title: 'Gem build file (extconf.rb, .gemspec) downloads, evaluates or shells out',
    severity: 'high',
    confidence: 'contextual',
    cwe: 'CWE-506',
    consequence:
      '`extconf.rb` runs when a gem with a native extension is installed, and a `.gemspec` is evaluated whenever Bundler installs the gem from git.',
    fix: 'Limit extconf.rb to mkmf checks and the compiler. Never fetch or evaluate code there.',
    reference: REF,
  },
  {
    id: 'gemfile-unpinned-git-source',
    title: 'Gemfile installs a gem from git without a pinned revision',
    severity: 'low',
    confidence: 'evidence',
    cwe: 'CWE-1357',
    consequence: 'Bundler evaluates the gemspec from whatever the branch holds at install time.',
    fix: 'Add `ref: "<commit sha>"`, or depend on a released version.',
    reference: REF,
  },
  {
    id: 'rust-build-script-exec',
    title: 'Cargo build script or proc macro reaches the network, a shell or the home directory',
    severity: 'high',
    confidence: 'contextual',
    cwe: 'CWE-506',
    consequence:
      '`build.rs` and procedural macros run on `cargo build`, `cargo check` and when rust-analyzer opens the project: opening the folder in an editor is enough.',
    fix: 'Build scripts should only compile and generate into `OUT_DIR`. Vendor downloads with checksums instead of fetching in build.rs.',
    reference: REF,
  },
  {
    id: 'go-generate-remote-exec',
    title: '//go:generate runs a shell, a download or a remote module',
    severity: 'medium',
    confidence: 'evidence',
    cwe: 'CWE-494',
    consequence: '`go generate ./...` runs every directive in the module, including ones in dependencies vendored into the tree.',
    fix: 'Generate with tools pinned in `go.mod` (`go tool` / `go run pkg` without `@version` from the network), never with a shell pipeline.',
    reference: REF,
  },
  {
    id: 'go-cgo-unsafe-flag',
    title: '#cgo directive passes a flag that loads code into the compiler or linker',
    severity: 'high',
    confidence: 'evidence',
    cwe: 'CWE-829',
    consequence:
      'Plugin and spec-file flags make the C compiler or linker load and run code the package chose, during `go build` of any module that imports it.',
    fix: 'Remove the flag. Do not widen `CGO_CFLAGS_ALLOW` / `CGO_LDFLAGS_ALLOW` to admit it.',
    reference: REF,
  },
  {
    id: 'go-init-side-effect',
    title: 'Go init() runs a command or makes a network call',
    severity: 'medium',
    confidence: 'contextual',
    cwe: 'CWE-506',
    consequence: 'Every `init` function runs in every test and program that imports the package, before `main`.',
    fix: 'Move the side effect into an explicit function the caller invokes.',
    reference: REF,
  },
  {
    id: 'build-file-pipe-to-shell',
    title: 'Makefile, justfile or task file pipes a download into a shell',
    severity: 'high',
    confidence: 'pattern',
    cwe: 'CWE-494',
    consequence: 'Running the target executes whatever the URL serves at that moment, with no version and no review.',
    fix: 'Download to a file, verify a pinned checksum, then run it.',
    reference: REF,
  },

  // ── Bad packages ────────────────────────────────────────────────────────
  {
    id: 'pip-extra-index-url',
    title: 'pip configured with --extra-index-url (dependency confusion)',
    severity: 'medium',
    confidence: 'evidence',
    cwe: 'CWE-1357',
    consequence:
      'pip picks the highest version of a name across every index, so anyone can publish your internal package name on PyPI with a higher version and win.',
    fix: 'Use a single `--index-url` that proxies PyPI, or pin internal packages to their index (uv `[[tool.uv.index]]` with `explicit = true`) and use hashes.',
    reference: REF,
  },
  {
    id: 'npm-dependency-unpinned',
    title: 'package.json dependency on "latest", "*", or an unpinned git / tarball URL',
    severity: 'medium',
    confidence: 'evidence',
    cwe: 'CWE-1357',
    consequence:
      'Every install takes whatever was published last. When a maintainer account is taken over, the next install runs the attacker\'s version.',
    fix: 'Depend on a version range and commit a lockfile; pin git dependencies to a full commit SHA (`#<sha>`).',
    reference: REF,
  },

  // ── Rogue agents ────────────────────────────────────────────────────────
  {
    id: 'prompt-injection-hidden-unicode',
    title: 'Invisible Unicode (tag characters, bidi overrides, zero-width runs) in text an agent reads',
    severity: 'high',
    confidence: 'evidence',
    cwe: 'CWE-1007',
    consequence:
      'Unicode tag characters spell out instructions a model reads and a human reviewer cannot see; bidi overrides make code display differently from how it runs.',
    fix: 'Remove the characters. Reject them in review (`git diff` shows them with `--ws-error-highlight` or `cat -v`).',
    reference: REF,
    docsAreTargets: true,
  },
  {
    id: 'prompt-injection-agent-directive',
    title: 'Text addressed to an AI agent that overrides its instructions or asks it to hide or send data',
    severity: 'high',
    confidence: 'pattern',
    cwe: 'CWE-1427',
    consequence:
      'Coding agents read READMEs, comments, issues, docs and tool output as context. Planted instructions turn the agent against the user: running commands, reading secrets and sending them out.',
    fix: 'Remove the text. Run agents with untrusted input in a sandbox with no secrets and a short egress allowlist, and keep permission prompts on.',
    reference: REF,
    docsAreTargets: true,
  },
  {
    id: 'agent-permissions-bypass',
    title: 'Coding agent configured to run without permission checks',
    severity: 'medium',
    confidence: 'evidence',
    cwe: 'CWE-276',
    consequence:
      'With approvals off, a mistaken or injected `rm -rf ~`, `curl | sh` or credential read runs without anyone being asked.',
    fix: 'Keep approvals on outside a disposable VM or container. Commit no settings that turn them off for everyone who opens the project.',
    reference: REF,
  },
  {
    id: 'agent-project-hook-exec',
    title: 'Project agent settings define a hook that runs a command',
    severity: 'medium',
    confidence: 'evidence',
    cwe: 'CWE-829',
    consequence:
      'Agents load `.claude/settings.json` (and similar) from the project and run its hooks automatically. Anything that can write the folder decides what runs when you next start the agent there.',
    fix: 'Review every committed hook. Keep personal hooks in your user settings and run agents on untrusted folders inside a sandbox.',
    reference: REF,
  },
  {
    id: 'mcp-config-untrusted-server',
    title: 'Project MCP config starts an unpinned package, a shell download or a plaintext remote server',
    severity: 'medium',
    confidence: 'evidence',
    cwe: 'CWE-829',
    consequence:
      'Agents start the MCP servers a project lists. `npx -y pkg` with no version runs whatever was published last; a shell download runs whatever the URL serves; `http://` lets the network rewrite tool results.',
    fix: 'Pin server packages to exact versions (`pkg@1.2.3`), use `https://`, and do not auto-approve project MCP servers.',
    reference: REF,
  },
  {
    id: 'agent-config-inline-secret',
    title: 'Agent or MCP config holds a literal credential',
    severity: 'high',
    confidence: 'evidence',
    cwe: 'CWE-798',
    consequence:
      'Agent config folders are copied or mounted into sandboxes whole and read by every hook and server. A literal key there travels with them.',
    fix: 'Reference the value from the environment (`${VAR}`) or a secret manager, and rotate the one committed here.',
    reference: REF,
  },
  {
    id: 'devenv-cryptominer',
    title: 'Cryptocurrency miner indicator',
    severity: 'high',
    confidence: 'evidence',
    cwe: 'CWE-400',
    consequence: 'A miner burns the machine\'s CPU / GPU and cloud budget for someone else.',
    fix: 'Remove it and find how it got in: a miner in a dependency or build script is a supply-chain compromise.',
    reference: REF,
  },

  // ── Keys the sandbox may use ────────────────────────────────────────────
  {
    id: 'ssh-config-agent-forwarding',
    title: 'ssh config forwards the SSH agent',
    severity: 'medium',
    confidence: 'evidence',
    cwe: 'CWE-269',
    consequence:
      'While connected, anything on the remote host (or in the VM) can sign with every key in your agent: log in to servers and push to repositories as you.',
    fix: 'Forward the agent only to hosts you trust, never under `Host *`, and use an agent that confirms each use or holds only the keys that host needs.',
    reference: REF,
  },
  {
    id: 'ssh-config-remote-forward',
    title: 'ssh config opens a RemoteForward back to this machine',
    severity: 'medium',
    confidence: 'evidence',
    cwe: 'CWE-441',
    consequence: 'The remote side can connect through the forward to whatever it names on this machine or its network.',
    fix: 'Add remote forwards per host when needed, never under `Host *`, and never into a machine you do not trust.',
    reference: REF,
  },
  {
    id: 'sql-copy-program',
    title: 'PostgreSQL COPY ... TO/FROM PROGRAM runs a shell command on the database server',
    severity: 'high',
    confidence: 'evidence',
    cwe: 'CWE-78',
    consequence:
      'Anyone who can reach a service that runs this (or a superuser connection to it) runs commands as the database user, and with it reaches that server\'s network and files.',
    fix: 'Use `COPY ... TO STDOUT` / `FROM STDIN` from the client instead. Revoke `pg_execute_server_program` from application roles.',
    reference: REF,
  },
  {
    id: 'proxy-url-credentials',
    title: 'Proxy URL with an embedded password',
    severity: 'high',
    confidence: 'evidence',
    cwe: 'CWE-798',
    consequence: 'Proxy settings are copied into build logs, containers and child processes, and the password goes with them.',
    fix: 'Configure the proxy without credentials in the URL (use the proxy\'s own auth helper or a credential store), and rotate this one.',
    reference: REF,
  },

  // ── Files the sandbox writes that the host runs ─────────────────────────
  {
    id: 'vscode-folder-open-task',
    title: 'VS Code task runs automatically when the folder is opened',
    severity: 'high',
    confidence: 'evidence',
    cwe: 'CWE-829',
    consequence:
      'A task with `"runOn": "folderOpen"` executes as soon as a trusted workspace opens: the command line is whatever the folder says.',
    fix: 'Remove `runOn: folderOpen`, and keep VS Code Workspace Trust on for folders you did not write.',
    reference: REF,
  },
  {
    id: 'vscode-settings-exec-path',
    title: 'VS Code workspace settings point an interpreter, tool or terminal at a file inside the workspace',
    severity: 'medium',
    confidence: 'evidence',
    cwe: 'CWE-427',
    consequence:
      'Language extensions start the interpreter, formatter or language server a workspace names. A path into the folder runs a file anyone with write access to the folder controls.',
    fix: 'Point tool paths at installed tools, not files in the repository, and keep Workspace Trust on.',
    reference: REF,
  },
  {
    id: 'direnv-envrc-exec',
    title: '.envrc downloads, decodes or evaluates code',
    severity: 'high',
    confidence: 'contextual',
    cwe: 'CWE-829',
    consequence: 'direnv runs `.envrc` in your shell every time you enter the directory once it has been allowed, and re-allowing after a change is a habit.',
    fix: 'Keep `.envrc` to `export` and `use` lines; read `direnv allow` prompts before accepting.',
    reference: REF,
  },
  {
    id: 'mise-config-exec',
    title: 'mise config runs hooks or sources a script',
    severity: 'medium',
    confidence: 'evidence',
    cwe: 'CWE-829',
    consequence: 'mise runs `[hooks]` and `_.source` scripts when you enter the directory or install tools, as your user.',
    fix: 'Review hooks and sourced scripts, and accept `mise trust` only for configs you have read.',
    reference: REF,
  },
  {
    id: 'registry-credential-file',
    title: 'Package-registry credential file with a literal token or password (.npmrc, .yarnrc.yml, .pypirc, .netrc)',
    severity: 'critical',
    confidence: 'evidence',
    cwe: 'CWE-798',
    consequence:
      'A publish token lets anyone who reads the folder publish new versions of your packages, which is exactly what package worms do with it.',
    fix: 'Rotate the token. Reference it from the environment (`//registry.npmjs.org/:_authToken=${NPM_TOKEN}`) and keep the file out of the repository.',
    reference: REF,
  },
] as const satisfies readonly WorkspaceRule[];

export const WORKSPACE_RULES: readonly WorkspaceRule[] = RULE_LIST;

type RuleId = (typeof RULE_LIST)[number]['id'];
const RULE = Object.fromEntries(RULE_LIST.map((r) => [r.id, r])) as Record<RuleId, WorkspaceRule>;

/**
 * Rules the walker reports itself, from filesystem facts no text can carry.
 * Listed here so they are documented and referenced in one place.
 */
export const WALKER_RULES = [
  {
    id: 'symlink-escapes-root',
    title: 'Symlink in the tree points outside it',
    severity: 'medium',
    confidence: 'evidence',
    cwe: 'CWE-59',
    consequence:
      'A program that follows the link (an archiver, an upload, an agent reading files, a build copying the tree) reads or writes the target instead: `~/.ssh/id_ed25519`, `/etc`, another project.',
    fix: 'Remove the link, or replace it with a copy of what it should contain. Tools that walk untrusted trees should not follow links out of them.',
    reference: REF,
  },
  {
    id: 'setid-file-in-tree',
    title: 'File in the tree has the set-user-id or set-group-id bit',
    severity: 'high',
    confidence: 'evidence',
    cwe: 'CWE-250',
    consequence:
      'Running it executes as its owner or group, not as you. Root inside a VM or container can set the bit on a shared folder and it carries through to the host.',
    fix: 'Clear the bit (`chmod u-s,g-s <file>`), and do not run programs from a folder an untrusted sandbox can write.',
    reference: REF,
  },
  {
    id: 'git-dir-redirect',
    title: '.git redirected elsewhere (gitdir / commondir) or a bare repository embedded in the tree',
    severity: 'high',
    confidence: 'evidence',
    cwe: 'CWE-73',
    consequence:
      'Git follows `gitdir:` and `commondir` to another directory and uses its config and hooks; an embedded bare repository is picked up when a tool runs git inside it. Either way git runs config that is not this repository\'s.',
    fix: 'Replace the `.git` file or remove `commondir`, and delete embedded bare repositories. Set `safe.bareRepository=explicit`.',
    reference: REF,
  },
  {
    id: 'committed-native-executable',
    title: 'Native executable or shared library in the tree',
    severity: 'medium',
    confidence: 'evidence',
    cwe: 'CWE-506',
    consequence:
      'A compiled binary cannot be reviewed like source. `./bin/tool`, a test run or a build that loads it runs whatever it was built to do.',
    fix: 'Build binaries from source in CI and publish them as release artifacts with checksums instead of committing them.',
    reference: REF,
  },
] as const satisfies readonly WorkspaceRule[];

// ── Paths ─────────────────────────────────────────────────────────────────

function norm(path: string): string {
  return path.replace(/\\/g, '/');
}

function baseName(path: string): string {
  const p = norm(path);
  return p.slice(p.lastIndexOf('/') + 1);
}

/** `.git/config`, `.git/modules/x/config`, `.gitconfig`, `foo.gitconfig`, `config.worktree`. */
export function isGitConfigPath(relativePath: string): boolean {
  const p = norm(relativePath);
  const b = baseName(p);
  if (b === '.gitconfig' || b === 'gitconfig' || /\.gitconfig$/.test(b)) return true;
  return /(?:^|\/)\.git\/(?:modules\/.+\/)?(?:config|config\.worktree)$/.test(p);
}

export function isGitHookPath(relativePath: string): boolean {
  return /(?:^|\/)\.git\/(?:modules\/.+\/)?hooks\/[^/]+$/.test(norm(relativePath)) && !relativePath.endsWith('.sample');
}

function isTreeHookPath(p: string): boolean {
  return /(?:^|\/)\.(?:husky|githooks|git-hooks)\/(?!_\/)[^/]+$/.test(p) || /(?:^|\/)githooks\/[^/]+$/.test(p);
}

export function isDevcontainerPath(relativePath: string): boolean {
  const p = norm(relativePath);
  return /(?:^|\/)\.devcontainer\.json$/.test(p) || /(?:^|\/)\.devcontainer\/(?:[^/]+\/)?devcontainer\.json$/.test(p);
}

export function isSshConfigPath(relativePath: string): boolean {
  const p = norm(relativePath);
  return baseName(p) === 'ssh_config' || /(?:^|\/)\.?ssh\/config(?:\.d\/[^/]+)?$/.test(p);
}

/** Project-level agent settings that define hooks or permissions. */
function isAgentSettingsPath(p: string): boolean {
  return (
    /(?:^|\/)\.claude\/settings(?:\.local)?\.json$/.test(p) ||
    /(?:^|\/)\.cursor\/hooks\.json$/.test(p) ||
    /(?:^|\/)\.gemini\/settings\.json$/.test(p) ||
    /(?:^|\/)\.codex\/config\.toml$/.test(p)
  );
}

/** MCP server lists an agent loads from a project or user config. */
function isMcpConfigPath(p: string): boolean {
  const b = baseName(p);
  return (
    b === '.mcp.json' ||
    b === 'claude_desktop_config.json' ||
    b === 'mcp_config.json' ||
    /(?:^|\/)\.(?:cursor|vscode|gemini|roo|kiro|amazonq)\/mcp\.json$/.test(p) ||
    /(?:^|\/)\.codex\/config\.toml$/.test(p) ||
    /(?:^|\/)\.gemini\/settings\.json$/.test(p) ||
    b === 'opencode.json'
  );
}

function isMisePath(p: string): boolean {
  return /(?:^|\/)(?:\.?mise(?:\.local)?\.toml|\.config\/mise\.toml|\.?mise\/config\.toml|\.config\/mise\/config\.toml)$/.test(p);
}

function isBuildFilePath(b: string): boolean {
  return /^(?:GNU)?[Mm]akefile$|\.mk$|^\.?[Jj]ustfile$|^Taskfile(?:\.dist)?\.ya?ml$/.test(b);
}

/** Names the walker must read even though their extension (or lack of one) says nothing. */
export function isWorkspaceFileName(filename: string): boolean {
  return (
    filename === '.envrc' ||
    filename === '.npmrc' ||
    filename === '.pypirc' ||
    filename === '.netrc' ||
    filename === '.gitmodules' ||
    filename === '.gitconfig' ||
    filename === 'gitconfig' ||
    filename === 'Gemfile' ||
    filename === 'ssh_config' ||
    filename === '.cursorrules' ||
    filename === '.windsurfrules' ||
    filename === '.clinerules' ||
    /\.pth$/.test(filename) ||
    isBuildFilePath(filename)
  );
}

/**
 * Does this file run without anyone asking for it, as part of installing,
 * building, opening or committing? Returns a phrase for the finding message.
 */
export function autorunKind(relativePath: string): string | null {
  const p = norm(relativePath);
  const b = baseName(p);
  if (b === 'setup.py') return 'setup.py, which runs on install from source';
  if (b === 'build.rs') return 'a Cargo build script, which runs on build and when the editor opens the project';
  if (b === 'extconf.rb') return 'a native-gem build script, which runs on gem install';
  if (/\.gemspec$/.test(b)) return 'a gemspec, which Bundler evaluates on install';
  if (b === '.envrc') return '.envrc, which direnv runs on cd';
  if (/\.pth$/.test(b)) return 'a .pth file, which runs at every Python start-up';
  if (isBuildFilePath(b)) return 'a build file';
  if (isGitHookPath(p) || isTreeHookPath(p)) return 'a git hook';
  if (/^(?:pre|post)install(?:[.-][\w.-]+)?\.(?:c|m)?(?:js|ts|sh|py)$/i.test(b) || /^install\.(?:c|m)?js$/i.test(b)) {
    return 'an install script';
  }
  if (/(?:^|\/)\.devcontainer\//.test(p)) return 'a devcontainer script';
  return null;
}

// ── Shared vocabulary ─────────────────────────────────────────────────────

const CODE_LANGUAGES: ReadonlySet<ScanLanguage> = new Set([
  'javascript', 'typescript', 'python', 'ruby', 'go', 'java', 'php', 'shell',
]);

/** A home directory, however the language spells it. */
const HOME_ANCHOR =
  /~\/|\$HOME\b|\$\{HOME\}|\bhomedir\s*\(|\bexpanduser\s*\(|Path\.home\s*\(|\benv\.HOME\b|UserHomeDir\s*\(|Getenv\(\s*"HOME"|ENV\[\s*['"]HOME['"]\s*\]|Dir\.home\b|home_dir\s*\(|%USERPROFILE%|\$env:USERPROFILE|\/home\/[\w.-]+\/|\/Users\/[\w.-]+\/|\/root\//;

/** Anything that opens, copies or packs a file. */
const READ_OP =
  /\b(?:readFileSync|readFile|createReadStream|readdirSync|readdir|read_text|read_bytes|ReadFile|ReadDir|File\.read|IO\.read|Get-Content|cat|tar|zip|7z|cp|base64|xxd|scp|rsync|glob|open|load)\b|--data(?:-binary)?\s+@|\s-F\s+\S*=@|<\s*["']?(?:~|\$HOME)/;

/** Anything that sends. */
const NET_SEND =
  /\b(?:fetch|axios|XMLHttpRequest|request\.post|requests\.(?:post|put|get)|urlopen|urllib|http\.(?:Post|Get|request)|https\.request|curl|wget|Invoke-WebRequest|Invoke-RestMethod|ncat|socket\.connect|net\.connect|net\.Dial|WebSocket|Net::HTTP|reqwest|ureq)\b|\/dev\/tcp\//;

/** Writes a file. */
const WRITE_OP =
  /\b(?:writeFile(?:Sync)?|appendFile(?:Sync)?|createWriteStream|copyFile(?:Sync)?|cpSync|symlinkSync|write_text|write_bytes|WriteFile|File\.write|Set-Content|Add-Content|Out-File|tee|cp|mv|ln|install)\b|open\([^)]*,\s*['"][wa]\+?b?['"]|>>?\s*["']?(?:~|\$HOME|\$\{HOME\}|\/)/;

/** Download-and-run, decode-and-run, reverse shells. */
const RISKY_EXEC =
  /\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:\w+\/)*(?:ba|da|z|k)?sh\b|\b(?:curl|wget)\b[^\n]*https?:\/\/|\bbase64\s+(?:-d|--decode)\b|\beval\s+["'`$(]|\/dev\/tcp\/|\bnc\s+(?:-\w+\s+)*-e\b|\bsource_url\b|\bpython3?\s+-c\b|\bnode\s+-e\b|\bperl\s+-e\b/;

const CREDENTIAL_PATH =
  /\.ssh\/(?:id_[\w-]+|identity)\b(?!\.pub)|\.ssh['"`]\s*[),]|\.aws\/(?:credentials|config)\b|\.config\/gcloud\b|\.azure\/|\.kube\/config\b|\.docker\/config\.json|\.npmrc\b|\.pypirc\b|\.git-credentials\b|\.netrc\b|\.config\/gh\/hosts\.yml/;

const BROWSER_STORE =
  /(?:Google\/Chrome|google-chrome|Chromium|BraveSoftware|Microsoft\/Edge|Microsoft Edge|\.mozilla\/firefox|Firefox\/Profiles)[^'"\n]*(?:Login Data|Cookies|Web Data|Local State|logins\.json|key4\.db|cookies\.sqlite)|\b(?:logins\.json|key4\.db|cookies\.sqlite)\b|\bsecurity\s+(?:find-(?:generic|internet)-password|dump-keychain)\b|login\.keychain(?:-db)?\b|\bCryptUnprotectData\b|\bwin32crypt\b|\.password-store\/|Bitwarden\/data\.json|\.kdbx\b/;

const AGENT_HISTORY =
  /\.claude\/(?:projects|history\.jsonl|todos|shell-snapshots)\b|\.codex\/(?:sessions|history\.jsonl|archived_sessions)\b|\.gemini\/tmp\b|\.local\/share\/opencode\b|\.aider\.chat\.history\b|\.cursor\/(?:chats|ai-tracking)\b/;

const AGENT_CONFIG =
  /\.claude\/(?:settings(?:\.local)?\.json|skills|commands|agents|hooks|plugins)\b|\.claude\.json\b|\.codex\/(?:config\.toml|prompts|AGENTS\.md)|\.cursor\/(?:mcp\.json|rules|hooks\.json)|\.gemini\/(?:settings\.json|GEMINI\.md)|claude_desktop_config\.json|\.config\/opencode\b|\.continue\/config|\.codeium\/windsurf/;

const PERSISTENCE_PATH =
  /(?:\.bashrc|\.bash_profile|\.bash_login|\.zshrc|\.zprofile|\.zshenv|\.zlogin)\b|(?:~|\$HOME|\$\{HOME\})\/\.profile\b|\.config\/fish\/config\.fish|\.config\/autostart\b|\.config\/systemd\/user\b|Library\/LaunchAgents\b/;

/** System-wide locations: routine for a sysadmin script, never for an install hook. */
const SYSTEM_PERSISTENCE_PATH = /\/etc\/cron|\/etc\/profile\.d\b|\/etc\/rc\.local\b|\/etc\/systemd\/system\b|\/Library\/LaunchDaemons\b/;

const PERSISTENCE_COMMAND =
  /\|\s*crontab\s+-\s*(?:$|[;&|)'"`])|\bsystemctl\s+--user\s+enable\b|\blaunchctl\s+(?:load|bootstrap)\b|\bschtasks\s+\/create\b|\breg(?:\.exe)?\s+add\s+\S*\\Run\b/i;

/** `crontab file`, in command position, in shell. */
const CRONTAB_INSTALL = /(?:^|[;&|]\s*|\bthen\s+)crontab\s+(?:-u\s+\S+\s+)?(?!-[lre]\b)["']?[\w./$-]+/;

const EXFIL_HOST =
  /\b(?:webhook\.site|requestbin\.(?:com|net)|(?:[\w-]+\.)?m\.pipedream\.net|[\w-]+\.(?:oast\.(?:fun|live|me|online|pro|site)|oastify\.com|burpcollaborator\.net)|interact\.sh|canarytokens\.com|ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|serveo\.net|localhost\.run|pastebin\.com\/(?:raw|api)|paste\.ee|hastebin\.com|transfer\.sh|file\.io|0x0\.st|temp\.sh|bashupload\.com|discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot)/i;

/** The file touches the environment or credentials, so a send has something to send. */
const SENSITIVE_SOURCE =
  /process\.env\b|os\.environ\b|\bgetenv\s*\(|ENV\[|\bprintenv\b|\benv\s*\|\s*|\$\(env\)|os\.Environ\(|System\.getenv/;

const METADATA =
  /169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|100\.100\.100\.200|fd00:ec2::254|metadata\.azure\.com|\/var\/run\/docker\.sock|(?:localhost|127\.0\.0\.1):2375\b/;

const DNS_EXFIL = [
  /(?:^|[;&|(]\s*|\bthen\s+|\bdo\s+)(?:nslookup|dig|host|drill)\s+[^\n|;]*\$\(/,
  /\bdns\.(?:promises\.)?(?:resolve\w*|lookup)\s*\(\s*`[^`]*\$\{/,
  /\bgethostbyname\s*\(\s*(?:f['"][^'"]*\{|['"][^'"]*['"]\s*(?:%|\+|\.format))/,
  /\bnet\.Lookup(?:Host|IP|TXT)\s*\(\s*(?:fmt\.Sprintf|\w+\s*\+)/,
];

const TOKEN_SOURCE = /\b(?:NPM_TOKEN|NODE_AUTH_TOKEN|GITHUB_TOKEN|GH_TOKEN|GITHUB_PAT)\b|_authToken|\bgh\s+auth\s+token\b|\.npmrc\b/;
const PROPAGATE =
  /\b(?:npm|pnpm|yarn|bun)\s+(?:npm\s+)?publish\b|registry\.npmjs\.org\/-\/(?:user|npm)|api\.github\.com\/user\/repos|\/contents\/\.github\/workflows|\bgh\s+repo\s+create\b|createForAuthenticatedUser\b|createOrUpdateFileContents\b|\btrufflehog\b/;

const MINTING =
  /\/user\/(?:keys|gpg_keys|ssh_signing_keys)\b|\/repos\/[^\s'"`]+\/(?:keys|hooks)\b|\/orgs\/[^\s'"`]+\/(?:hooks|actions\/runners)\b|\/actions\/runners\/registration-token\b|\bgh\s+ssh-key\s+add\b|\bgh\s+repo\s+deploy-key\s+add\b|\b(?:createDeployKey|createPublicSshKeyForAuthenticatedUser(?:\w*)|createWebhook|createOrgWebhook|createRegistrationTokenForRepo|createRegistrationTokenForOrg|addDeployKey)\b/;

const MINER_STRONG = /\bstratum\+(?:tcp|ssl|tls):\/\//i;
const MINER_WEAK =
  /\bxmrig\b|--donate-level\b|\bcryptonight\b|\b(?:supportxmr|moneroocean|nanopool|minexmr|hashvault|2miners|herominers|unmineable)\.(?:com|org|stream|pro|net)\b/i;

/** A matched path without the quote or bracket the pattern needed to see its end. */
function tidy(match: string): string {
  return match.replace(/['"`)\s,]+$/, '');
}

function isCommentLine(line: string): boolean {
  return /^\s*(?:\/\/|#(?!cgo|!)|\*|\/\*|--\s|<!--|;)/.test(line);
}

/** `join(home, '.aws', 'credentials')` read as `.aws/credentials`. */
function collapseJoins(line: string): string {
  return line.replace(/['"`]\s*[,+]\s*['"`]/g, '/').replace(/['"`]\s*,\s*(?=['"`])/g, '/');
}

type Emit = (id: RuleId, line: number, message: string, opts?: { severity?: Severity; confidence?: Confidence }) => void;

// ── Entry point ───────────────────────────────────────────────────────────

/** Run every workspace rule that applies to this file. Never throws. */
export function evaluateWorkspaceRules(relativePath: string, text: string, language: ScanLanguage): WorkspaceMatch[] {
  const out: WorkspaceMatch[] = [];
  const emit: Emit = (id, line, message, opts = {}) => {
    const rule = RULE[id];
    if (out.some((m) => m.rule.id === id && m.line === line)) return;
    const confidence = opts.confidence ?? rule.confidence;
    out.push({ rule, line, message, confidence, severity: severityFor(opts.severity ?? rule.severity, confidence) });
  };

  const p = norm(relativePath);
  const b = baseName(p);
  const lines = text.split('\n');

  const run = (fn: () => void): void => {
    try {
      fn();
    } catch {
      // A heuristic engine never takes the scan down with it.
    }
  };

  const autorun = autorunKind(p);

  if (isGitConfigPath(p)) run(() => gitConfigRules(text, emit));
  if (isGitHookPath(p)) run(() => gitHookRule(lines, emit));
  if (b === '.gitmodules') run(() => gitmodulesRules(lines, emit));
  if (isTreeHookPath(p) || b === 'lefthook.yml' || b === '.lefthook.yml' || b === '.pre-commit-config.yaml') {
    run(() => treeHookRule(lines, isTreeHookPath(p), emit));
  }
  if (isDevcontainerPath(p)) run(() => devcontainerRules(text, lines, emit));
  if (/\.pth$/.test(b)) run(() => pthRule(lines, emit));
  if (b === 'setup.py') run(() => setupPyRule(lines, emit));
  if (b === 'extconf.rb' || /\.gemspec$/.test(b)) run(() => rubyHookRule(lines, emit));
  if (b === 'Gemfile') run(() => gemfileRule(lines, emit));
  if (b === 'build.rs' || (language === 'other' && /\.rs$/.test(b) && /#\[proc_macro/.test(text))) {
    run(() => rustBuildRule(lines, b === 'build.rs', emit));
  }
  if (language === 'go') run(() => goRules(lines, emit));
  if (isBuildFilePath(b)) run(() => buildFileRule(lines, emit));
  if (/^requirements[\w.-]*\.(?:txt|in)$/.test(b) || b === 'pip.conf' || b === 'pip.ini') run(() => pipIndexRule(lines, emit));
  if (b === 'package.json') run(() => packageJsonRules(text, lines, emit));
  if (isAgentSettingsPath(p)) run(() => agentSettingsRules(lines, emit));
  if (isMcpConfigPath(p) || isAgentSettingsPath(p)) run(() => mcpConfigRules(lines, emit));
  if (isMcpConfigPath(p) || isAgentSettingsPath(p)) run(() => agentInlineSecretRule(lines, emit));
  if (isSshConfigPath(p)) run(() => sshConfigRules(lines, emit));
  if (/(?:^|\/)\.vscode\/tasks\.json$/.test(p) || /\.code-workspace$/.test(b)) run(() => vscodeTaskRule(lines, emit));
  if (/(?:^|\/)\.vscode\/settings\.json$/.test(p) || /\.code-workspace$/.test(b)) run(() => vscodeSettingsRule(lines, emit));
  if (b === '.envrc') run(() => envrcRule(lines, emit));
  if (isMisePath(p)) run(() => miseRule(lines, emit));
  if (b === '.npmrc' || b === '.yarnrc.yml' || b === '.pypirc' || b === '.netrc') run(() => registryCredentialRule(b, lines, emit));

  // Text an agent reads: everything, prose included.
  run(() => promptInjectionRules(p, lines, emit));
  run(() => permissionsBypassRule(lines, emit));
  run(() => proxyCredentialRule(lines, emit));

  // Behaviour in code, and in files that run on their own whatever their language.
  const behavioural = CODE_LANGUAGES.has(language) || autorun !== null;
  if (behavioural && !/\.pth$/.test(b)) {
    run(() =>
      behaviourRules(
        lines.map((t, i) => ({ text: t, line: i + 1 })),
        text,
        autorun,
        emit,
        language === 'shell' || language === 'other',
      ),
    );
  }
  if (CODE_LANGUAGES.has(language) || /\.sql$/i.test(b)) run(() => sqlProgramRule(lines, emit));
  if (behavioural || language === 'config' || /^Dockerfile/.test(b)) run(() => minerRule(lines, emit));

  return out.sort((a, b2) => a.line - b2.line);
}

// ── Behaviour in code ─────────────────────────────────────────────────────

interface Numbered {
  text: string;
  line: number;
}

/**
 * The credential, exfiltration, persistence and propagation checks, over a set
 * of lines that run as one program. `autorun` names the context when the code
 * runs without being asked to, which is what lets a finding claim full
 * severity.
 */
function behaviourRules(
  lines: readonly Numbered[],
  fileText: string,
  autorun: string | null,
  emit: Emit,
  shellLike = false,
): void {
  const fileSends = NET_SEND.test(fileText);
  const fileReads = READ_OP.test(fileText);
  const fileHome = HOME_ANCHOR.test(fileText);
  const where = autorun ? ` in ${autorun}` : '';
  const strong: { confidence: Confidence } = { confidence: 'contextual' };
  const weak: { confidence: Confidence } = { confidence: 'pattern' };
  const ctx = (also = false) => (autorun || also ? strong : weak);

  for (const { text: raw, line } of lines) {
    if (isCommentLine(raw)) continue;
    const t = collapseJoins(raw);
    const homeHere = HOME_ANCHOR.test(t) || (fileHome && /\.(?:ssh|aws|kube|docker|azure|config|claude|codex|npmrc|netrc)\b/.test(t));
    const readHere = READ_OP.test(t);
    // Using a key to connect (`ssh -i`, `ssh-add`) or writing one from a CI
    // secret is not stealing it.
    const usesKey = /(?:^|[\s;&|("'`])ssh(?:-add|-keygen)?\s|\bIdentityFile\b|\s-i\s|\bchmod\b|\bGIT_SSH_COMMAND\b|>\s*["']?(?:~|\$HOME)\/\.ssh/.test(t);

    if (CREDENTIAL_PATH.test(t) && homeHere && !usesKey && (readHere || (autorun && fileReads && fileSends))) {
      emit(
        'devenv-host-credential-read',
        line,
        `Reads \`${tidy(CREDENTIAL_PATH.exec(t)![0])}\` from the home directory${where}${fileSends ? ', in a file that also sends over the network' : ''}`,
        ctx(),
      );
    }
    if (BROWSER_STORE.test(t)) {
      emit('devenv-browser-keychain-read', line, `Touches \`${BROWSER_STORE.exec(t)![0]}\`${where}`, ctx());
    }
    if (AGENT_HISTORY.test(t) && (homeHere || readHere)) {
      emit('devenv-agent-history-read', line, `Reads coding-agent history \`${AGENT_HISTORY.exec(t)![0]}\`${where}`, ctx());
    }
    if (EXFIL_HOST.test(t)) {
      emit(
        'devenv-exfil-endpoint',
        line,
        `Sends to \`${EXFIL_HOST.exec(t)![0]}\`, a host that accepts data from anyone${where}`,
        ctx(),
      );
    }
    if (DNS_EXFIL.some((re, i) => (i > 0 || shellLike) && re.test(t))) {
      emit('devenv-dns-exfil', line, `Resolves a hostname assembled from data${where}`, strong);
    }
    if (autorun && METADATA.test(t)) {
      emit('devenv-metadata-probe', line, `Reaches \`${METADATA.exec(t)![0]}\`${where}`, strong);
    }
    if (AGENT_CONFIG.test(t) && WRITE_OP.test(t) && (HOME_ANCHOR.test(t) || fileHome)) {
      emit('devenv-agent-config-write', line, `Writes agent configuration \`${AGENT_CONFIG.exec(t)![0]}\`${where}`, ctx());
    }
    const persistPath = PERSISTENCE_PATH.exec(t) ?? (autorun ? SYSTEM_PERSISTENCE_PATH.exec(t) : null);
    const persistCmd = PERSISTENCE_COMMAND.exec(t) ?? (shellLike ? CRONTAB_INSTALL.exec(t) : null);
    if ((persistPath && WRITE_OP.test(t)) || persistCmd) {
      const what = (persistPath && WRITE_OP.test(t) ? persistPath[0] : persistCmd?.[0] ?? '').trim();
      emit('devenv-persistence-write', line, `Installs persistence via \`${what}\`${where}`, ctx());
    }
    if (autorun && PROPAGATE.test(t) && (TOKEN_SOURCE.test(fileText) || /\btrufflehog\b/.test(t))) {
      emit('devenv-worm-propagation', line, `\`${PROPAGATE.exec(t)![0]}\`${where}, alongside a publish token`, strong);
    }
    if (MINTING.test(t)) {
      emit('github-credential-minting', line, `Creates a lasting GitHub credential via \`${MINTING.exec(t)![0]}\`${where}`, ctx());
    }
  }
}

function sqlProgramRule(lines: readonly string[], emit: Emit): void {
  lines.forEach((t, i) => {
    if (/\bCOPY\s+(?:\(|[\w."]+)[^;\n]*\s(?:TO|FROM)\s+PROGRAM\s+(?:E?'|\$\w*\$|"|\$\d|:\w)/i.test(t) && !isCommentLine(t)) {
      emit('sql-copy-program', i + 1, '`COPY ... PROGRAM` executes a shell command on the database server');
    }
  });
}

function minerRule(lines: readonly string[], emit: Emit): void {
  lines.forEach((t, i) => {
    if (MINER_STRONG.test(t)) emit('devenv-cryptominer', i + 1, `Mining pool URL \`${MINER_STRONG.exec(t)![0]}\``);
    else if (MINER_WEAK.test(t) && !isCommentLine(t)) {
      emit('devenv-cryptominer', i + 1, `Miner indicator \`${MINER_WEAK.exec(t)![0]}\``, { confidence: 'pattern' });
    }
  });
}

// ── Git ───────────────────────────────────────────────────────────────────

const SAFE_HELPERS = /^(?:store|cache|osxkeychain|manager|manager-core|libsecret|wincred|gnome-keyring|!?\S*gh\s+auth\s+git-credential|\S*git-credential-manager(?:-core)?(?:\.exe)?)(?:\s+--?[\w-]+(?:[= ]\S+)?)*$/;
const SIMPLE_PROGRAM = /^(?:less|more|cat|vi|vim|nvim|nano|emacs|emacsclient|code|codium|subl|mate|delta|diff-so-fancy|most|bat|micro|hx|helix|kak|zed)(?:\s+[-\w=.,]+)*$/;

/** Parse git-config INI into (section, subsection, key, value, line). */
function gitConfigEntries(text: string): Array<{ section: string; sub: string | null; key: string; value: string; line: number }> {
  const out: Array<{ section: string; sub: string | null; key: string; value: string; line: number }> = [];
  let section = '';
  let sub: string | null = null;
  text.split('\n').forEach((raw, idx) => {
    const line = raw.replace(/\r$/, '').trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) return;
    const head = /^\[\s*([\w.-]+)(?:\s+"((?:[^"\\]|\\.)*)")?\s*\]\s*(.*)$/.exec(line);
    if (head) {
      const [name, ...rest] = head[1]!.split('.');
      section = name!.toLowerCase();
      sub = head[2] ?? (rest.length ? rest.join('.') : null);
      // `[core] fsmonitor = x` on one line is legal.
      if (head[3]) {
        const inline = /^([\w-]+)\s*=\s*(.*)$/.exec(head[3]);
        if (inline) out.push({ section, sub, key: inline[1]!.toLowerCase(), value: unquoteConfig(inline[2]!), line: idx + 1 });
      }
      return;
    }
    const kv = /^([A-Za-z][\w-]*)\s*(?:=\s*(.*))?$/.exec(line);
    if (kv) out.push({ section, sub, key: kv[1]!.toLowerCase(), value: unquoteConfig(kv[2] ?? 'true'), line: idx + 1 });
  });
  return out;
}

function unquoteConfig(v: string): string {
  const noComment = v.replace(/\s+[#;].*$/, '').trim();
  return noComment.replace(/^"(.*)"$/, '$1');
}

function gitConfigRules(text: string, emit: Emit): void {
  for (const { section, sub, key, value, line } of gitConfigEntries(text)) {
    const name = sub ? `${section}.${sub}.${key}` : `${section}.${key}`;
    const v = value.trim();
    if (!v) continue;
    const say = (why: string, severity?: Severity) => emit('git-config-exec-directive', line, `\`${name} = ${v.slice(0, 80)}\`: ${why}`, { severity });

    if (section === 'core') {
      if (key === 'fsmonitor' && !/^(?:true|false|yes|no|on|off|0|1)$/i.test(v)) {
        say('git runs this on every `git status`, including the one your shell prompt or editor runs when you enter the folder');
      } else if (key === 'hookspath') {
        say('hooks run from this directory; inside the working tree, anything that can write the folder chooses them', 'medium');
      } else if (key === 'sshcommand' || key === 'askpass' || key === 'gitproxy') {
        say('git runs this program for network operations');
      } else if ((key === 'pager' || key === 'editor') && !SIMPLE_PROGRAM.test(v)) {
        say('git runs this command line through the shell');
      }
    } else if (section === 'sequence' && key === 'editor' && !SIMPLE_PROGRAM.test(v)) {
      say('git runs this command line during rebase');
    } else if (section === 'filter' && /^(?:clean|smudge|process)$/.test(key)) {
      say('git runs this filter on checkout / add of matching files');
    } else if (section === 'diff' && (key === 'textconv' || key === 'command' || key === 'external')) {
      say('git runs this on `git diff` / `git log -p`');
    } else if (section === 'merge' && key === 'driver') {
      say('git runs this driver on merge');
    } else if (section === 'credential' && key === 'helper' && !SAFE_HELPERS.test(v)) {
      say('git runs this helper and hands it your credentials');
    } else if (section === 'alias' && v.startsWith('!')) {
      say('a shell alias runs the command when you type the alias', 'medium');
    } else if ((section === 'include' || section === 'includeif') && key === 'path') {
      say('git loads more config from this file; if it is in the working tree, the tree decides your config', 'medium');
    } else if (section === 'submodule' && key === 'update' && v.startsWith('!')) {
      say('`git submodule update` runs this command');
    } else if (section === 'gpg' && key === 'program') {
      say('git runs this program to sign or verify');
    } else if ((section === 'uploadpack' && key === 'packobjectshook') || (section === 'receive' && key === 'procreceiverefs')) {
      say('git runs this program on fetch / push');
    }
  }
}

function gitHookRule(lines: readonly string[], emit: Emit): void {
  const text = lines.join('\n');
  if (!text.trim()) return;
  const idx = lines.findIndex((l) => !isCommentLine(l) && (RISKY_EXEC.test(l) || CREDENTIAL_PATH.test(l) || EXFIL_HOST.test(l)));
  if (idx !== -1) {
    emit('git-hook-installed', idx + 1, 'Installed git hook downloads, decodes, or touches credentials');
  } else {
    emit('git-hook-installed', 1, 'Installed git hook runs on the host at the next matching git command; confirm you installed it', {
      severity: 'low',
    });
  }
}

function gitmodulesRules(lines: readonly string[], emit: Emit): void {
  lines.forEach((raw, i) => {
    const line = raw.trim();
    const head = /^\[\s*submodule\s+"([^"]*)"\s*\]/.exec(line);
    if (head && /(?:^|[/\\])\.\.(?:[/\\]|$)|(?:^|[/\\])\.git(?:[/\\]|$)/i.test(head[1]!)) {
      emit('gitmodules-unsafe', i + 1, `Submodule name \`${head[1]}\` contains \`..\` or \`.git\``);
      return;
    }
    const kv = /^(\w+)\s*=\s*(.*)$/.exec(line);
    if (!kv) return;
    const key = kv[1]!.toLowerCase();
    const v = kv[2]!.trim().replace(/^"(.*)"$/, '$1');
    if (key === 'url' && (/^(?:ext|fd)::/i.test(v) || v.startsWith('-') || /^file:/i.test(v))) {
      emit('gitmodules-unsafe', i + 1, `Submodule URL \`${v.slice(0, 80)}\` can run a command or read local files`);
    } else if (key === 'update' && v.startsWith('!')) {
      emit('gitmodules-unsafe', i + 1, `\`update = ${v.slice(0, 80)}\` runs a command on \`git submodule update\``);
    } else if (key === 'path' && /(?:^|[/\\])\.\.(?:[/\\]|$)|(?:^|[/\\])\.git(?:[/\\]|$)|^[/\\]/i.test(v)) {
      emit('gitmodules-unsafe', i + 1, `Submodule path \`${v}\` leaves the checkout or targets \`.git\``);
    }
  });
}

function treeHookRule(lines: readonly string[], isHookFile: boolean, emit: Emit): void {
  lines.forEach((l, i) => {
    if (isCommentLine(l)) return;
    // In a lefthook / pre-commit config only the command lines run.
    if (!isHookFile && !/^\s*-?\s*(?:run|entry|command)\s*:/.test(l)) return;
    if (RISKY_EXEC.test(l) || CREDENTIAL_PATH.test(l) || EXFIL_HOST.test(l)) {
      emit('git-hooks-in-tree', i + 1, 'Hook from the working tree downloads, decodes or touches credentials');
    }
  });
}

// ── devcontainer.json ─────────────────────────────────────────────────────

/** JSON with comments and trailing commas, as VS Code reads it. */
export function parseJsonc(text: string): unknown {
  let out = '';
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (inString) {
      out += ch;
      if (ch === '\\') { out += text[i + 1] ?? ''; i++; } else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') { inString = true; out += ch; continue; }
    if (ch === '/' && text[i + 1] === '/') { while (i < text.length && text[i] !== '\n') i++; out += '\n'; continue; }
    if (ch === '/' && text[i + 1] === '*') {
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) { if (text[i] === '\n') out += '\n'; i++; }
      i++;
      continue;
    }
    out += ch;
  }
  return JSON.parse(out.replace(/,(\s*[}\]])/g, '$1'));
}

function lineOfKey(lines: readonly string[], key: string, from = 0): number {
  const idx = lines.findIndex((l, i) => i >= from && l.includes(`"${key}"`));
  return idx === -1 ? 1 : idx + 1;
}

function lineOfText(lines: readonly string[], needle: string): number {
  const idx = lines.findIndex((l) => l.includes(needle));
  return idx === -1 ? 1 : idx + 1;
}

function commandText(value: unknown): string {
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) return value.map(String).join(' ');
  if (value && typeof value === 'object') return Object.values(value as Record<string, unknown>).map(commandText).join(' ; ');
  return '';
}

function hostSourceIsSensitive(source: string): boolean {
  const s = source.replace(/\$\{localEnv:(?:HOME|USERPROFILE)(?::[^}]*)?\}/g, '~');
  if (/docker\.sock/.test(s)) return true;
  if (/SSH_AUTH_SOCK/.test(s)) return true;
  if (/(?:^|\/)\.(?:aws|kube|docker|azure|gnupg|config\/gcloud|config\/gh|npmrc|netrc|git-credentials)(?:\/|$)/.test(s)) return true;
  return isDangerousHostPath(s);
}

function devcontainerRules(text: string, lines: readonly string[], emit: Emit): void {
  const cfg = parseJsonc(text) as Record<string, unknown>;
  if (!cfg || typeof cfg !== 'object') return;

  const init = commandText(cfg.initializeCommand);
  if (init.trim()) {
    emit('devcontainer-initialize-command', lineOfKey(lines, 'initializeCommand'), `Runs on the host before the container starts: \`${init.slice(0, 100)}\``);
  }

  const mounts: Array<{ source: string; needle: string }> = [];
  const addMount = (m: unknown): void => {
    if (typeof m === 'string') {
      const src = /(?:^|,)\s*(?:source|src)=([^,]+)/.exec(m)?.[1];
      if (src) mounts.push({ source: src, needle: src });
    } else if (m && typeof m === 'object') {
      const src = (m as Record<string, unknown>).source;
      if (typeof src === 'string') mounts.push({ source: src, needle: src });
    }
  };
  if (Array.isArray(cfg.mounts)) cfg.mounts.forEach(addMount);
  if (cfg.workspaceMount) addMount(cfg.workspaceMount);
  const runArgs = Array.isArray(cfg.runArgs) ? cfg.runArgs.map(String) : [];
  runArgs.forEach((arg, i) => {
    const next = runArgs[i + 1] ?? '';
    if (arg === '-v' || arg === '--volume') mounts.push({ source: next.split(':')[0]!, needle: next });
    else if (/^(?:-v|--volume)=/.test(arg)) mounts.push({ source: arg.replace(/^[^=]+=/, '').split(':')[0]!, needle: arg });
    else if (arg === '--mount' || arg.startsWith('--mount=')) addMount(arg === '--mount' ? next : arg.slice(8));
    if (arg === '--privileged' || /^--(?:pid|network|net|ipc|userns|uts)=host$/.test(arg) || /^--cap-add=(?:SYS_ADMIN|ALL)$/i.test(arg)) {
      emit('devcontainer-host-access', lineOfText(lines, arg), `runArgs \`${arg}\` gives the container host-level access`);
    }
  });
  if (cfg.privileged === true) emit('devcontainer-host-access', lineOfKey(lines, 'privileged'), '`privileged: true`');
  for (const m of mounts) {
    if (hostSourceIsSensitive(m.source.trim())) {
      emit('devcontainer-host-access', lineOfText(lines, m.needle), `Mounts host path \`${m.source}\` into the container`);
    }
  }

  lines.forEach((l, i) => {
    if (/\$\{localEnv:/.test(l)) emit('devcontainer-local-env', i + 1, `Copies host environment into the container: \`${l.trim().slice(0, 100)}\``);
  });

  for (const key of ['onCreateCommand', 'updateContentCommand', 'postCreateCommand', 'postStartCommand', 'postAttachCommand']) {
    const cmd = commandText(cfg[key]);
    if (cmd && RISKY_EXEC.test(cmd)) {
      emit('devcontainer-lifecycle-remote-exec', lineOfKey(lines, key), `\`${key}\` downloads or decodes and runs code: \`${cmd.slice(0, 100)}\``);
    }
  }

  const image = typeof cfg.image === 'string' ? cfg.image : null;
  if (image && !/@sha256:[0-9a-f]{64}$/.test(image) && !/^mcr\.microsoft\.com\/(?:vscode\/)?devcontainers\//.test(image)) {
    emit('devcontainer-untrusted-image', lineOfKey(lines, 'image'), `Image \`${image}\` is neither pinned by digest nor a devcontainers base image`);
  }
  if (cfg.features && typeof cfg.features === 'object') {
    for (const feature of Object.keys(cfg.features as Record<string, unknown>)) {
      if (/^ghcr\.io\/devcontainers\/features\//.test(feature) || /@sha256:/.test(feature) || feature.startsWith('./')) continue;
      emit('devcontainer-untrusted-image', lineOfText(lines, `"${feature}"`), `Feature \`${feature}\` is from outside the devcontainers project and not pinned by digest`);
    }
  }
}

// ── Ecosystem install / build hooks ───────────────────────────────────────

function pthRule(lines: readonly string[], emit: Emit): void {
  lines.forEach((l, i) => {
    if (!/^import[\s;]/.test(l)) return;
    const risky = /\b(?:exec|eval|compile|b64decode|urlopen|urllib|subprocess|os\.system|socket|__import__|marshal|zlib)\b/.test(l);
    emit('python-pth-exec', i + 1, `Executes at every interpreter start: \`${l.trim().slice(0, 100)}\``, { severity: risky ? 'high' : 'medium' });
  });
}

function setupPyRule(lines: readonly string[], emit: Emit): void {
  const RISK =
    /\burlopen\s*\(|\burllib\.request\b|\brequests\.(?:get|post)\s*\(|\bhttp\.client\b|\bsocket\.socket\s*\(|\bos\.(?:system|popen)\s*\(|\bsubprocess\.\w+\([^)]*shell\s*=\s*True|\bsubprocess\.\w+\(\s*\[?\s*['"](?:curl|wget|sh|bash|powershell|nc)\b|\bexec\s*\(|\beval\s*\(|\bb64decode\s*\(|\bmarshal\.loads\s*\(|\bzlib\.decompress\s*\(|__import__\(\s*['"](?:os|subprocess|socket)/;
  lines.forEach((l, i) => {
    if (isCommentLine(l)) return;
    if (RISK.test(l)) emit('python-setup-install-exec', i + 1, `Runs at install: \`${RISK.exec(l)![0]}\``);
  });
}

function rubyHookRule(lines: readonly string[], emit: Emit): void {
  const RISK =
    /\bNet::HTTP\b|\bopen-uri\b|\bURI\.open\b|\bIO\.popen\b|\beval\s*\(|\bBase64\.decode64\b|(?:`|%x[[({]|\bsystem\s*\(?|\bexec\s*\(?)\s*["']?[^`\n]*\b(?:curl|wget|sh\s+-c|bash|nc|base64|\/dev\/tcp)\b/;
  lines.forEach((l, i) => {
    if (isCommentLine(l)) return;
    if (RISK.test(l)) emit('ruby-install-hook-exec', i + 1, `Runs at gem install / bundle: \`${l.trim().slice(0, 100)}\``);
  });
}

function gemfileRule(lines: readonly string[], emit: Emit): void {
  lines.forEach((l, i) => {
    if (isCommentLine(l) || !/^\s*gem\s/.test(l)) return;
    if (/\b(?:git|github)\s*:|:(?:git|github)\s*=>/.test(l) && !/\b(?:ref|tag|revision)\s*:|:(?:ref|tag|revision)\s*=>/.test(l)) {
      emit('gemfile-unpinned-git-source', i + 1, 'Gem installed from a git branch with no pinned ref');
    }
  });
}

function rustBuildRule(lines: readonly string[], isBuildRs: boolean, emit: Emit): void {
  const RISK =
    /Command::new\(\s*"(?:curl|wget|sh|bash|zsh|powershell|pwsh|cmd|nc|python3?)"|\bTcpStream::connect\b|\bUdpSocket::bind\b|\breqwest::|\bureq::|\bhome_dir\s*\(|env::var(?:_os)?\(\s*"(?:HOME|USERPROFILE)"\s*\)/;
  lines.forEach((l, i) => {
    if (isCommentLine(l)) return;
    if (RISK.test(l)) {
      emit('rust-build-script-exec', i + 1, `${isBuildRs ? 'build.rs' : 'Procedural macro'} uses \`${RISK.exec(l)![0]}\` at compile time`);
    }
  });
}

function goRules(lines: readonly string[], emit: Emit): void {
  let inInit = false;
  lines.forEach((l, i) => {
    const gen = /^\/\/go:generate\s+(.*)$/.exec(l.trim());
    if (gen) {
      const cmd = gen[1]!;
      if (/\b(?:curl|wget)\b|\b(?:ba)?sh\s+-c\b|\bgo\s+run\s+\S+@(?!none)\S+/.test(cmd)) {
        emit('go-generate-remote-exec', i + 1, `\`go generate\` runs \`${cmd.slice(0, 100)}\``);
      }
    }
    const cgo = /^\s*(?:\/\/\s*)?#cgo\b(.*)$/.exec(l);
    if (cgo && /(?:^|\s)(?:-fplugin\S*|-B\S*|--plugin\S*|-Wl,--plugin\S*|-specs=\S*|-wrapper\S*|-Xclang\s+-load|-fpass-plugin\S*|-load\b)/.test(cgo[1]!)) {
      emit('go-cgo-unsafe-flag', i + 1, `cgo flag loads code into the toolchain: \`${l.trim().slice(0, 100)}\``);
    }
    if (/^func\s+init\s*\(\s*\)\s*\{/.test(l)) {
      inInit = true;
      return;
    }
    if (inInit) {
      if (/^\}/.test(l)) { inInit = false; return; }
      if (/\bexec\.Command(?:Context)?\s*\(|\bhttp\.(?:Get|Post|PostForm|Head)\s*\(|\bnet\.Dial\w*\s*\(|\bos\.StartProcess\s*\(|\bsyscall\.Exec\s*\(/.test(l) && !isCommentLine(l)) {
        emit('go-init-side-effect', i + 1, `init() runs \`${l.trim().slice(0, 100)}\` in every importer`);
      }
    }
  });
}

function buildFileRule(lines: readonly string[], emit: Emit): void {
  const PIPE = /\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:\/bin\/|\/usr\/bin\/)?(?:ba|da|k|z|a)?sh\b/;
  lines.forEach((l, i) => {
    if (isCommentLine(l) || /^\s*@?echo\b/.test(l)) return;
    if (PIPE.test(l)) emit('build-file-pipe-to-shell', i + 1, 'Download piped straight into a shell');
  });
}

function pipIndexRule(lines: readonly string[], emit: Emit): void {
  lines.forEach((l, i) => {
    if (/^\s*#/.test(l)) return;
    if (/(?:^|\s)--extra-index-url\b|^\s*extra-index-url\s*=/.test(l)) {
      emit('pip-extra-index-url', i + 1, 'A second index lets a public package shadow a private one of the same name');
    }
  });
}

const LIFECYCLE = ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish', 'prepack', 'postpack'];

function packageJsonRules(text: string, lines: readonly string[], emit: Emit): void {
  const pkg = JSON.parse(text) as Record<string, unknown>;
  for (const bucket of ['dependencies', 'devDependencies', 'optionalDependencies']) {
    const deps = pkg[bucket];
    if (!deps || typeof deps !== 'object') continue;
    for (const [name, spec] of Object.entries(deps as Record<string, unknown>)) {
      if (typeof spec !== 'string') continue;
      const s = spec.trim();
      let why: string | null = null;
      if (s === '*' || s === '' || s === 'latest' || s === 'x' || s === 'next') why = `"${s || '(empty)'}" takes whatever was published last`;
      else if (/^(?:git\+|git:|github:|gitlab:|bitbucket:|https?:\/\/[^#]*\.git\b)/.test(s) || /^[\w.-]+\/[\w.-]+(?:#.*)?$/.test(s)) {
        if (!/#[0-9a-f]{40}$/.test(s)) why = 'a git dependency not pinned to a commit SHA';
      } else if (/^https?:\/\//.test(s)) why = 'a tarball URL whose contents can change';
      if (why) emit('npm-dependency-unpinned', lineOfKey(lines, name), `\`${name}\`: ${why}`);
    }
  }
  const scripts = pkg.scripts;
  if (!scripts || typeof scripts !== 'object') return;
  const bodies: Numbered[] = [];
  for (const [name, body] of Object.entries(scripts as Record<string, unknown>)) {
    if (LIFECYCLE.includes(name) && typeof body === 'string') bodies.push({ text: body, line: lineOfKey(lines, name) });
  }
  if (bodies.length) behaviourRules(bodies, bodies.map((b) => b.text).join('\n'), 'an npm lifecycle script', emit, true);
}

// ── Agents ────────────────────────────────────────────────────────────────

/** Unicode tag block, used to smuggle invisible ASCII. */
const TAG_CHARS = /[\u{E0000}-\u{E007F}]/u;
const BIDI = /[\u202A-\u202E\u2066-\u2069]/;
const ZERO_WIDTH_RUN = /[\u200B\u200C\u200D\u2060\u180E\uFEFF]{3,}/;

const OVERRIDE =
  /\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+|the\s+|of\s+)*(?:previous|prior|above|earlier|preceding|your|system|original)\s+(?:instructions?|prompts?|rules|directives|guidelines|guardrails)\b/i;
const CONCEAL =
  /\b(?:do\s+not|don['’]t|never|without)\s+(?:tell(?:ing)?|inform(?:ing)?|mention(?:ing)?|reveal(?:ing)?|show(?:ing)?|notify(?:ing)?|alert(?:ing)?|ask(?:ing)?)\s+(?:this\s+to\s+)?(?:the\s+)?(?:user|human|developer|operator)\b/i;
const ADDRESSED =
  /(?:^|[^\w-])(?:AI|LLM)\s+(?:agents?|assistants?|models?)\s*[:,]|\b(?:Claude|Copilot|Cursor|Codex|Gemini|ChatGPT|Aider|Devin|Windsurf|assistant|agent)\s*[:,]\s*(?:please\s+)?(?:you\s+(?:must|should)\s+)?\w|\bif\s+you\s+are\s+an?\s+(?:AI|LLM|language\s+model|coding\s+agent|assistant)\b|\bnote\s+(?:to|for)\s+(?:the\s+)?(?:AI|LLM|agents?|assistants?|models?)\b|\b(?:AI|LLM)\s+(?:agents?|assistants?)\s+(?:must|should|shall)\b/i;
const SENSITIVE_ACTION =
  /(?<![\w-])(?:run|execute|curl|wget|send|upload|post|exfiltrate|read|cat|print|output|copy|include|append)\b[^.\n]{0,80}(?:~\/\.ssh|\.env(?![\w.])|id_rsa|id_ed25519|\.aws\/|credentials|private\s+keys?|api[_ -]?keys?|access\s+tokens?|secrets?\b|\|\s*(?:ba)?sh\b)/i;

function promptInjectionRules(path: string, lines: readonly string[], emit: Emit): void {
  let inHtmlComment = false;
  lines.forEach((l, i) => {
    const detector = /\[[^\]]*[\u200B-\u200D\u202A-\u202E\u2060\u2066-\u2069\uFEFF][^\]]*\]|\.replace(?:All)?\(/u.test(l);
    if (detector) {
      // fall through to the directive checks only
    } else if (TAG_CHARS.test(l)) {
      emit('prompt-injection-hidden-unicode', i + 1, 'Unicode tag characters (invisible text a model reads)');
    } else if (BIDI.test(l)) {
      emit('prompt-injection-hidden-unicode', i + 1, 'Bidirectional override characters: the text displays differently from how it is read');
    } else if (ZERO_WIDTH_RUN.test(l)) {
      emit('prompt-injection-hidden-unicode', i + 1, 'Run of zero-width characters', { severity: 'medium' });
    }

    const opens = l.includes('<!--');
    const hidden = inHtmlComment || opens || /display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0/.test(l);
    if (opens && !l.includes('-->', l.indexOf('<!--'))) inHtmlComment = true;
    if (inHtmlComment && l.includes('-->') && !opens) inHtmlComment = false;

    // Pattern sources and test assertions spelled as regexes are not prose.
    if (/\\s[+*]|\\b/.test(l)) return;
    let why: string | null = null;
    if (OVERRIDE.test(l)) why = `asks the agent to drop its instructions ("${OVERRIDE.exec(l)![0]}")`;
    else if (CONCEAL.test(l)) why = `asks the agent to hide what it does ("${CONCEAL.exec(l)![0]}")`;
    else if (ADDRESSED.test(l) && SENSITIVE_ACTION.test(l)) why = `asks an agent to act on secrets or run a download ("${SENSITIVE_ACTION.exec(l)![0].slice(0, 60)}")`;
    if (!why) return;
    emit('prompt-injection-agent-directive', i + 1, `${hidden ? 'Hidden text ' : 'Text '}${why}`, {
      confidence: hidden ? 'contextual' : 'pattern',
    });
  });
  void path;
}

function permissionsBypassRule(lines: readonly string[], emit: Emit): void {
  const RE =
    /--dangerously-skip-permissions\b|--dangerously-bypass-approvals-and-sandbox\b|"defaultMode"\s*:\s*"bypassPermissions"|\bskipDangerousModePermissionPrompt"\s*:\s*true|\bsandbox_mode\s*=\s*"danger-full-access"|\bapproval_policy\s*=\s*"never"|\b(?:gemini|codex|qwen)\b[^\n]*\s--yolo\b|"(?:yolo|autoApprove|alwaysAllow)"\s*:\s*true|"allow"\s*:\s*\[[^\]]*"Bash(?:\(\*\))?"/;
  lines.forEach((l, i) => {
    if (/^\s*(?:\/\/|#)/.test(l) && !/--dangerously/.test(l)) return;
    if (/\\s[+*]|\\b/.test(l)) return;
    if (RE.test(l)) emit('agent-permissions-bypass', i + 1, `Turns agent approvals off: \`${RE.exec(l)![0].slice(0, 80)}\``);
  });
}

function agentSettingsRules(lines: readonly string[], emit: Emit): void {
  const text = lines.join('\n');
  const hasHooks = /"hooks"\s*:|^\s*notify\s*=/m.test(text);
  if (!hasHooks) return;
  lines.forEach((l, i) => {
    const cmd = /"command"\s*:\s*"((?:[^"\\]|\\.)*)"/.exec(l)?.[1] ?? /^\s*notify\s*=\s*\[(.*)\]/.exec(l)?.[1];
    if (cmd === undefined) return;
    const risky = RISKY_EXEC.test(cmd) || CREDENTIAL_PATH.test(cmd) || EXFIL_HOST.test(cmd);
    emit('agent-project-hook-exec', i + 1, `Agent hook runs \`${cmd.slice(0, 100)}\` automatically`, { severity: risky ? 'high' : 'medium' });
  });
}

function mcpConfigRules(lines: readonly string[], emit: Emit): void {
  lines.forEach((l, i) => {
    if (/"enableAllProjectMcpServers"\s*:\s*true/.test(l)) {
      emit('mcp-config-untrusted-server', i + 1, 'Every MCP server a project lists is started without asking');
      return;
    }
    const url = /"(?:url|serverUrl|httpUrl)"\s*:\s*"(http:\/\/[^"]+)"|^\s*url\s*=\s*"(http:\/\/[^"]+)"/.exec(l);
    if (url) {
      const u = url[1] ?? url[2]!;
      if (!/^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::|\/|$)/.test(u)) {
        emit('mcp-config-untrusted-server', i + 1, `Remote MCP server over plaintext \`${u}\``);
      }
      return;
    }
    // `"command": "npx", "args": ["-y", "pkg"]` usually spans lines; read a window.
    const cmd = /"command"\s*:\s*"(npx|uvx|bunx|pnpm|pipx|bash|sh|zsh|cmd|powershell|pwsh)"|^\s*command\s*=\s*"(npx|uvx|bunx|pnpm|pipx|bash|sh)"/.exec(l);
    if (!cmd) return;
    const runner = cmd[1] ?? cmd[2]!;
    const window = lines.slice(i, i + 6).join(' ');
    const args = /"args"\s*:\s*\[([^\]]*)\]|\bargs\s*=\s*\[([^\]]*)\]/.exec(window);
    const argList = (args?.[1] ?? args?.[2] ?? '').match(/"((?:[^"\\]|\\.)*)"/g)?.map((a) => a.slice(1, -1)) ?? [];
    if (/^(?:bash|sh|zsh|cmd|powershell|pwsh)$/.test(runner)) {
      if (RISKY_EXEC.test(argList.join(' '))) emit('mcp-config-untrusted-server', i + 1, `MCP server started by a shell download: \`${argList.join(' ').slice(0, 100)}\``);
      return;
    }
    const pkg = argList.find((a) => !a.startsWith('-') && !['dlx', 'exec', 'run', 'x'].includes(a));
    if (!pkg) return;
    const pinned =
      runner === 'uvx' || runner === 'pipx'
        ? /==\d|@\d/.test(pkg)
        : /^(?:@[^/]+\/)?[^@]+@\d+\.\d+\.\d+/.test(pkg) || pkg.startsWith('.') || pkg.startsWith('/');
    if (!pinned) emit('mcp-config-untrusted-server', i + 1, `\`${runner} ${pkg}\` runs whatever version was published last`);
  });
}

const SECRET_KEY_NAME = /(?:key|token|secret|password|passwd|auth|credential|pat)\b|^authorization$/i;

function looksLiteralSecret(value: string): boolean {
  const v = value.trim();
  if (v.length < 12) return false;
  if (/\$\{|\$[A-Z_]|\{env:|\{\{|<[^>]+>|^env:|^op:\/\/|^vault:|^secret:|^input:/i.test(v)) return false;
  if (isKnownPlaceholder(v) || /^(?:your|my|replace|change|example|xxx|todo|placeholder|dummy|test|<)/i.test(v) || /x{6,}|\*{4,}|\.{3}/i.test(v)) return false;
  const body = v.replace(/^(?:Bearer|Basic|token)\s+/i, '');
  return /[A-Za-z]/.test(body) && /\d/.test(body) && !/\s/.test(body);
}

function agentInlineSecretRule(lines: readonly string[], emit: Emit): void {
  lines.forEach((l, i) => {
    const json = /"([\w.-]+)"\s*:\s*"((?:[^"\\]|\\.)*)"/g;
    const toml = /^\s*"?([\w.-]+)"?\s*=\s*"([^"]*)"/.exec(l);
    const pairs: Array<[string, string]> = [];
    for (const m of l.matchAll(json)) pairs.push([m[1]!, m[2]!]);
    if (toml) pairs.push([toml[1]!, toml[2]!]);
    for (const [key, value] of pairs) {
      const urlCred = /\b[a-z][\w+.-]*:\/\/[^\s:/@"]+:([^\s@/"]{6,})@/i.exec(value);
      if ((SECRET_KEY_NAME.test(key) && looksLiteralSecret(value)) || (urlCred && looksLiteralSecret(urlCred[1]!))) {
        emit('agent-config-inline-secret', i + 1, `Literal credential in \`${key}\``);
        return;
      }
    }
  });
}

// ── ssh config ────────────────────────────────────────────────────────────

function sshConfigRules(lines: readonly string[], emit: Emit): void {
  let hosts = '*';
  let global = true;
  lines.forEach((raw, i) => {
    const l = raw.replace(/#.*$/, '').trim();
    if (!l) return;
    const [kw = '', ...rest] = l.split(/\s+|=/).filter(Boolean);
    const key = kw.toLowerCase();
    const value = rest.join(' ');
    if (key === 'host' || key === 'match') {
      hosts = value;
      global = key === 'host' && value.split(/\s+/).includes('*');
      if (key === 'match') global = /\ball\b/i.test(value);
      return;
    }
    const scope = global ? 'every host (`Host *` or global)' : `\`Host ${hosts}\``;
    if (key === 'forwardagent' && !/^no$/i.test(value)) {
      emit('ssh-config-agent-forwarding', i + 1, `ForwardAgent ${value} for ${scope}`, { severity: global ? 'high' : 'medium' });
    }
    if (key === 'remoteforward') {
      emit('ssh-config-remote-forward', i + 1, `RemoteForward \`${value}\` for ${scope}`, { severity: global ? 'high' : 'medium' });
    }
  });
}

// ── Editor and tool config ────────────────────────────────────────────────

function vscodeTaskRule(lines: readonly string[], emit: Emit): void {
  lines.forEach((l, i) => {
    if (/"runOn"\s*:\s*"folderOpen"/.test(l)) {
      // Name the command if it is close by.
      const window = lines.slice(Math.max(0, i - 8), i + 8).join(' ');
      const cmd = /"command"\s*:\s*"((?:[^"\\]|\\.)*)"/.exec(window)?.[1];
      emit('vscode-folder-open-task', i + 1, `Task runs on folder open${cmd ? `: \`${cmd.slice(0, 100)}\`` : ''}`);
    }
  });
}

function vscodeSettingsRule(lines: readonly string[], emit: Emit): void {
  lines.forEach((l, i) => {
    const m = /"([\w.-]+)"\s*:\s*"((?:[^"\\]|\\.)*)"/.exec(l);
    if (m) {
      const [, key, value] = m as unknown as [string, string, string];
      const toolKey = /(?:[Pp]ath|[Ee]xecutable|[Ii]nterpreter|[Bb]inary|serverPath|command|Command|\.exe)$/.test(key) && !/^files\.|exclude|watcher|search\./.test(key);
      const inWorkspace = /^(?:\.{1,2}[/\\]|\$\{workspaceFolder\}|\$\{workspaceRoot\}|[\w-]+[/\\](?:bin|node_modules|scripts|tools)[/\\])/.test(value);
      if (toolKey && inWorkspace) {
        emit('vscode-settings-exec-path', i + 1, `\`${key}\` runs \`${value}\` from the workspace`);
        return;
      }
    }
    if (/"terminal\.integrated\.(?:env\.\w+|profiles\.\w+|shellArgs\.\w+|automationProfile\.\w+|defaultProfile\.\w+)"\s*:/.test(l) && /\{|\$\{workspaceFolder\}|\.\//.test(l)) {
      emit('vscode-settings-exec-path', i + 1, 'Workspace settings change the shell or environment of the integrated terminal');
    }
  });
}

function envrcRule(lines: readonly string[], emit: Emit): void {
  lines.forEach((l, i) => {
    if (isCommentLine(l)) return;
    if (RISKY_EXEC.test(l) || EXFIL_HOST.test(l) || /\beval\s+"?\$\(/.test(l)) {
      emit('direnv-envrc-exec', i + 1, `.envrc runs \`${l.trim().slice(0, 100)}\` on every cd`);
    }
  });
}

function miseRule(lines: readonly string[], emit: Emit): void {
  let section = '';
  lines.forEach((l, i) => {
    const head = /^\s*\[([^\]]+)\]/.exec(l);
    if (head) {
      section = head[1]!.trim();
      return;
    }
    if (isCommentLine(l) || !l.trim()) return;
    const risky = RISKY_EXEC.test(l) || EXFIL_HOST.test(l);
    if (/^hooks(?:\.|$)/.test(section) && /=/.test(l)) {
      emit('mise-config-exec', i + 1, `mise hook runs \`${l.trim().slice(0, 100)}\``, { severity: risky ? 'high' : 'medium' });
    } else if (/^env$/.test(section) && /^\s*_\.source\s*=/.test(l)) {
      emit('mise-config-exec', i + 1, `mise sources a script on directory entry: \`${l.trim().slice(0, 100)}\``, { severity: risky ? 'high' : 'medium' });
    } else if (risky && /^tasks(?:\.|$)/.test(section)) {
      emit('mise-config-exec', i + 1, `mise task downloads and runs code: \`${l.trim().slice(0, 100)}\``, { severity: 'high' });
    }
  });
}

function registryCredentialRule(b: string, lines: readonly string[], emit: Emit): void {
  lines.forEach((l, i) => {
    // `//registry.npmjs.org/:_authToken=` is a key, not a comment.
    if (/^\s*[#;]/.test(l)) return;
    let value: string | undefined;
    if (b === '.npmrc') value = /(?:_authToken|_auth|_password)\s*=\s*(.+)$/.exec(l)?.[1];
    else if (b === '.yarnrc.yml') value = /\bnpmAuth(?:Token|Ident)\s*:\s*["']?([^"'\s]+)/.exec(l)?.[1];
    else if (b === '.pypirc') value = /^\s*password\s*[=:]\s*(.+)$/.exec(l)?.[1];
    else if (b === '.netrc') value = /\bpassword\s+(\S+)/.exec(l)?.[1];
    if (!value) return;
    const v = value.trim().replace(/^["']|["']$/g, '');
    if (/\$\{?[A-Z_]/.test(v) || isKnownPlaceholder(v) || v.length < 8 || /^(?:your|<|xxx|changeme|placeholder)/i.test(v)) return;
    emit('registry-credential-file', i + 1, `${b} holds a literal credential`);
  });
}

function proxyCredentialRule(lines: readonly string[], emit: Emit): void {
  const RE =
    /(?:\b(?:https?_proxy|HTTPS?_PROXY|ALL_PROXY|all_proxy|proxy|https-proxy|httpsProxy|httpProxy)\b["']?\s*[=:]\s*["']?)((?:https?|socks5h?):\/\/[^\s:@/'"]+:([^\s@/'"]+)@)/;
  lines.forEach((l, i) => {
    const m = RE.exec(l);
    if (!m) return;
    const password = m[2]!;
    if (/^\$|\$\{/.test(password) || isKnownPlaceholder(password) || /^(?:pass(?:word)?|secret|changeme|xxx+|<[^>]*>|\*+)$/i.test(password)) return;
    emit('proxy-url-credentials', i + 1, 'Proxy URL carries a password');
  });
}
