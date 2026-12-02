# Untrusted code in a developer workspace

## Summary

A checkout is not only source code. Git, package managers, editors, dev
containers and coding agents all run programs that files in the folder name,
often the moment the folder is opened. Anyone who can write the folder (a
malicious dependency, a rogue or prompt-injected coding agent, a VM or
container sharing the folder) can plant one of these and get code running on
the developer's machine, or read its credentials and send them out.

## Preconditions

- The attacker can write files into a project folder the developer later uses
  on their own machine: through a dependency's install script, a pull request,
  an agent working in a sandbox that shares the folder, or a downloaded repo.
- The developer (or their shell prompt, editor or agent) runs ordinary tools in
  that folder: `git status`, `npm install`, `make`, opening it in an editor,
  starting a coding agent.

## Chain

The techniques below are grouped by what the attacker is after. Each names the
ThreatCrush check that reads it.

### 1. Steal what is on the machine

1. **SSH keys and cloud / registry logins.** An install script reads
   `~/.ssh/id_*`, `~/.aws/credentials`, `~/.kube/config`,
   `~/.docker/config.json`, `~/.npmrc` and sends them home.
   `devenv-host-credential-read`
2. **Browser and keychain stores.** Saved passwords and session cookies from
   browser profiles, the macOS keychain or a password-manager vault.
   `devenv-browser-keychain-read`
3. **Coding-agent history.** Transcripts under `~/.claude`, `~/.codex` and
   similar hold whatever was pasted into earlier sessions.
   `devenv-agent-history-read`
4. **Secrets in the project folder.** `.env`, a project `.npmrc` with a token,
   `.pypirc`, `.netrc`. `registry-credential-file`, plus the existing
   `secret-committed-env-file` and `secret-*` rules.

### 2. Get git to run a program on the host

5. **Git config programs.** `.git/config` keys that name a command:
   `core.fsmonitor` (run by every `git status`, including the one a shell
   prompt runs on `cd`), `core.hooksPath`, `core.sshCommand`, `core.pager`,
   `core.editor`, `filter.*.clean|smudge`, `diff.*.textconv`,
   `credential.helper`, `!` aliases, `include.path`.
   `git-config-exec-directive`
6. **Installed hooks.** An executable `.git/hooks/post-checkout` written by
   something other than you. `git-hook-installed`
7. **Hooks in the working tree.** `.husky/`, `.githooks/`, lefthook or
   pre-commit configs whose commands download or decode code.
   `git-hooks-in-tree`
8. **Submodules.** `.gitmodules` with an `ext::` / `fd::` URL, a URL starting
   with `-`, `update = !command`, or a path with `..` / `.git`.
   `gitmodules-unsafe`
9. **A redirected `.git`.** A `.git` file whose `gitdir:` leaves the tree, a
   `.git/commondir`, or a bare repository embedded under another name.
   `git-dir-redirect`

### 3. Get data out

10. **Collector and paste hosts.** Request bins, paste sites, tunnels and chat
    webhooks that accept data from anyone. `devenv-exfil-endpoint`
11. **DNS tunnelling.** Encode the data into a hostname and resolve it.
    `devenv-dns-exfil`
12. **Local and metadata services.** An install hook calling the cloud
    metadata address or the Docker API. `devenv-metadata-probe`

### 4. Spread and stay

13. **Agent config in the home directory.** Writing a hook, skill or MCP
    server into `~/.claude`, `~/.codex`, `~/.cursor`.
    `devenv-agent-config-write`
14. **Classic persistence.** Lines appended to `~/.bashrc`, crontab entries,
    systemd user units, LaunchAgents. `devenv-persistence-write`
15. **Package worms.** Install-time code that reads an npm or GitHub token and
    publishes, creates repositories or runs a secret harvester.
    `devenv-worm-propagation`
16. **Minting lasting credentials.** Adding an SSH key, deploy key, webhook or
    self-hosted runner with a borrowed token, so access outlives rotation.
    `github-credential-minting`
17. **Symlinks out of the folder.** A link to `~/.ssh/id_ed25519` that an
    upload, archiver or agent follows. `symlink-escapes-root`
18. **Set-id files.** Root in a VM or container sets the set-user-id bit on a
    file in a shared folder. `setid-file-in-tree`
19. **Mining.** Pool URLs and miner flags. `devenv-cryptominer`

### 5. Run through the build

20. **npm / yarn / pnpm / bun lifecycle scripts.** The existing
    `manifest-risky-install-lifecycle-script`, plus every check in groups 1, 3
    and 4 applied to `preinstall` / `install` / `postinstall` / `prepare`
    bodies.
21. **Python.** `setup.py` that fetches, decodes or shells out
    (`python-setup-install-exec`); a `.pth` file with an `import` line, which
    runs at every interpreter start (`python-pth-exec`).
22. **Ruby.** `extconf.rb` / `.gemspec` that fetches or shells out
    (`ruby-install-hook-exec`); Gemfile git sources with no pinned ref
    (`gemfile-unpinned-git-source`).
23. **Rust.** `build.rs` or a procedural macro reaching the network, a shell or
    the home directory; rust-analyzer runs these on folder open.
    `rust-build-script-exec`
24. **Go.** `//go:generate` running a shell or download
    (`go-generate-remote-exec`), `#cgo` flags that load compiler or linker
    plugins (`go-cgo-unsafe-flag`), `init()` with side effects
    (`go-init-side-effect`).
25. **Makefiles, justfiles, task files.** `curl | sh` in a target.
    `build-file-pipe-to-shell`

### 6. Bad packages and images

26. **Dependency confusion.** `--extra-index-url` in pip config
    (`pip-extra-index-url`), plus the existing `manifest-dependency-confusion`
    and `manifest-typosquat`.
27. **Compromised maintainers.** Dependencies on `latest`, `*`, or git / tarball
    URLs with no pinned commit. `npm-dependency-unpinned`
28. **Dev containers.** `initializeCommand` runs on the host
    (`devcontainer-initialize-command`); mounts of `~/.ssh`, cloud config or
    the Docker socket, and `--privileged` (`devcontainer-host-access`);
    `${localEnv:...}` (`devcontainer-local-env`); lifecycle commands that pipe
    a download to a shell (`devcontainer-lifecycle-remote-exec`); unpinned
    third-party images and features (`devcontainer-untrusted-image`).

### 7. Turn the agent

29. **Prompt injection.** Text in a README, comment, issue template or tool
    description that tells an agent to drop its instructions, hide what it does,
    or act on secrets (`prompt-injection-agent-directive`), and invisible Unicode
    that carries instructions a reviewer cannot see
    (`prompt-injection-hidden-unicode`).
30. **Approvals off.** Committed settings or scripts that run agents with
    permission checks disabled. `agent-permissions-bypass`
31. **Project agent config.** Hooks in `.claude/settings.json` that run
    commands (`agent-project-hook-exec`); `.mcp.json` servers that run an
    unpinned package, a shell download or a plaintext remote
    (`mcp-config-untrusted-server`); literal keys in agent config
    (`agent-config-inline-secret`).

### 8. Editor and tool config the host runs

32. **VS Code.** Tasks set to run on folder open (`vscode-folder-open-task`);
    interpreter, formatter or terminal settings pointing into the workspace
    (`vscode-settings-exec-path`).
33. **direnv and mise.** `.envrc` that downloads, decodes or evaluates
    (`direnv-envrc-exec`); mise hooks and `_.source` (`mise-config-exec`).
34. **Committed binaries.** ELF / Mach-O / PE files that cannot be reviewed.
    `committed-native-executable`

### 9. Network and keys reachable from a sandbox

35. **SSH agent forwarding and remote forwards** under `Host *`.
    `ssh-config-agent-forwarding`, `ssh-config-remote-forward`
36. **Database services that run programs.** PostgreSQL `COPY ... PROGRAM`.
    `sql-copy-program`
37. **Proxy passwords in URLs.** `proxy-url-credentials`

## Indicators of compromise

- New or changed keys in `.git/config` naming a program; executable files in
  `.git/hooks/` you did not install; a `.git/commondir`.
- New entries in `~/.bashrc`, crontab, `~/.config/systemd/user`,
  `~/Library/LaunchAgents`, `~/.claude/settings.json` hooks or MCP servers.
- Outbound requests during `npm install` / `pip install` / `cargo build` to
  request-bin, paste or tunnel hosts, or DNS queries for long random
  subdomains.
- New SSH keys, deploy keys, webhooks or self-hosted runners on GitHub accounts
  and repositories; new package versions you did not publish; new public
  repositories containing dumps of environment variables.

## Detection

`threatcrush scan <path>` runs every check above. The walker additionally
inspects `.git/config`, submodule configs and executable hooks (only the
workspace rules run there, not the credential rules, because CI checkouts keep
a token in `.git/config` by design), follows no symlinks but reports the ones
that leave the tree, and checks mode bits.

Behaviour found in code (credential reads, collector hosts, persistence) is
reported at full severity when the file runs without being asked (install
scripts, `setup.py`, `build.rs`, `extconf.rb`, git hooks, `.envrc`,
Makefiles, devcontainer scripts, npm lifecycle scripts) and capped at medium
elsewhere, where the same line is often a deliberate feature.

What it cannot see: an attack that only happens at runtime (DNS rebinding,
domain fronting, a proxy bypass, a VM escape), a payload fetched by code that
looks ordinary, and anything in the home directory outside the scanned tree.
Host-side state (your own `~/.ssh/config`, agent settings) is checked only if
you point the scan at it.

## Mitigation

1. Run installs, builds and coding agents for code you did not write inside a
   VM or container that mounts only the project folder, gets no home-directory
   credentials, and reaches the network through an allowlist.
2. Never run host git, editors or agents in a folder an untrusted sandbox can
   write without reviewing `.git/config`, `.git/hooks`, `.vscode/`, `.claude/`,
   `.mcp.json`, `.envrc` and `mise.toml` first; or work on a clone and fetch
   the sandbox's commits for review.
3. Use fine-grained, repository-scoped tokens; keep VS Code Workspace Trust,
   direnv and mise approval prompts, and agent permission prompts on.
4. If a chain already ran: rotate every credential the machine held, list and
   remove SSH keys, deploy keys, webhooks and runners on every account the
   tokens reached, check recently published package versions, and remove
   persistence from shell startup files, schedulers and agent config.

## References

- Git documentation: `git-config` (`core.fsmonitor`, `core.hooksPath`,
  `safe.bareRepository`) and `githooks`.
- Dev Container specification: lifecycle scripts and `initializeCommand`.
- npm documentation: lifecycle scripts; pip documentation: `--extra-index-url`.
- Python `site` module documentation: `.pth` files.
- Related entries: [CI forced command that runs a repo-controlled compose
  file](ci-forced-command-compose.md), [Stolen GitHub App keys left
  unrotated](unrotated-github-app-keys.md).
