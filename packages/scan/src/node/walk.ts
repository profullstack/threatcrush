/**
 * The filesystem half of the scan engine: walk a tree, read what is scannable,
 * hand the text to the rules.
 *
 * Split from `../text.ts` because this file imports `node:fs` and that one must
 * not. The package's default entry point is consumed by browser bundles, and a
 * single filesystem import anywhere in its graph breaks all of them. Everything
 * that needs a disk lives behind the `./node` entry point instead.
 */

import {
  closeSync, existsSync, fstatSync, lstatSync, openSync, readdirSync, readFileSync, readlinkSync, readSync, statSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, extname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { ControlAudit } from '../controls';
import { attackVector } from '../references';
import { isAuthorizedKeysPath } from '../deploy-rules';
import { isEnvFileName, SENSITIVE_FILES } from '../secret-rules';
import { isWorkspaceFileName, WALKER_RULES } from '../workspace-rules';
import {
  collectSuppressions,
  languageOf,
  languageOfShebang,
  SCAN_EXTENSIONS,
  scanManifest,
  scanText,
  scanWorkspaceFile,
  SKIP_DIRS,
} from '../text';
import type { ScanFinding, ScanLanguage } from '../types';
import { severityRank } from '../types';

export interface ScanOptions {
  /** Skip files larger than this. Defaults to 1 MiB. */
  maxFileBytes?: number;
  /** Called once per file actually read, for progress reporting. */
  onFile?: (path: string) => void;
  /** Restrict to these rule categories. Defaults to all. */
  categories?: readonly ScanFinding['category'][];
  /**
   * Paths to skip, as globs over repository-relative POSIX paths.
   *
   * Merged with a `.threatcrushignore` file at the scan root, if present. The
   * intended use is generated output, vendored trees, and — the case that
   * prompted this — a scanner's own rule definitions and test fixtures, which
   * are vulnerable-looking by design and otherwise dominate its self-scan.
   *
   * Excluding is not the same as finding nothing: the count of skipped paths
   * is reported (`ScanReport.excluded`) and surfaced, so a scan silenced by a
   * broad glob cannot be mistaken for a clean one.
   */
  exclude?: readonly string[];
  /**
   * Also report security controls the tree has no evidence of.
   *
   * Opt-in, because an absence is a weaker claim than a present defect and
   * this one is answered from the whole tree rather than from a line — see
   * `../controls.ts`. Silently produces nothing when the tree serves no HTTP.
   */
  missingControls?: boolean;
}

/**
 * Compile exclusion globs into one predicate over relative POSIX paths.
 *
 * gitignore-flavoured: `*` matches within a path segment, `**` across
 * segments, `?` a single non-slash character. A pattern with no `/` matches by
 * name at any depth — `__tests__` excludes every directory so named — while a
 * pattern containing `/` is anchored to the scan root. Blank lines and `#`
 * comments are ignored, so a `.threatcrushignore` file can be passed straight
 * in. Exported for its own tests.
 */
export function compileExcludes(patterns: readonly string[]): (relPath: string) => boolean {
  const matchers = patterns
    .map((p) => p.trim())
    .filter((p) => p.length > 0 && !p.startsWith('#'))
    .map(compilePattern);
  if (matchers.length === 0) return () => false;
  return (relPath) => {
    const segs = relPath.split('/');
    return matchers.some((m) => m(segs));
  };
}

/**
 * Matching is done segment by segment, in code, rather than by compiling the
 * glob into one big regex.
 *
 * A cross-segment regex — `(?:[^/]+/)*` for depth, a dot-star for `**` — is the
 * shape that backtracks quadratically on a path full of slashes, the
 * polynomial-ReDoS CodeQL flags and this scanner has its own rule for. There is
 * no way to feed a whole path through a single generated pattern without that
 * risk. Splitting both the pattern and the path on `/` and walking them with a
 * two-pointer (the classic `**` alignment) removes it entirely: each per-segment
 * regex is a trivial `^…$` with a single quantifier and is tested against one
 * bounded segment, never the whole path.
 */
const GLOBSTAR = Symbol('globstar');
type SegMatcher = RegExp | typeof GLOBSTAR;

function compilePattern(pattern: string): (segs: readonly string[]) => boolean {
  // Trailing slashes are trimmed without a regex: `/\/+$/` is unanchored, so
  // `replace` retries at every start position and is quadratic on a value that
  // is all slashes — the very polynomial-ReDoS this file is avoiding.
  const withoutLead = pattern.replace(/^\.?\//, '');
  let end = withoutLead.length;
  while (end > 0 && withoutLead[end - 1] === '/') end -= 1;
  const p = withoutLead.slice(0, end);

  // A pattern with no `/` matches by name at any depth: excluded if any single
  // segment matches it.
  if (!p.includes('/')) {
    if (p === '**') return () => true;
    const rx = segToRegExp(p);
    return (segs) => segs.some((s) => rx.test(s));
  }

  const raw = p.split('/');
  // A trailing `**` means "the contents of", so it must not match the directory
  // itself — the path has to be strictly deeper than the leading parts.
  const trailingGlobstar = raw[raw.length - 1] === '**';
  const core = trailingGlobstar ? raw.slice(0, -1) : raw;
  const parts: SegMatcher[] = core.map((s) => (s === '**' ? GLOBSTAR : segToRegExp(s)));

  return (segs) => {
    const end = matchPrefix(parts, segs);
    if (end < 0) return false;
    // `end` is where the pattern stopped; everything past it is the pruned
    // subtree. A prefix match covers the path and all of its descendants;
    // `dir/**` additionally requires at least one descendant.
    return trailingGlobstar ? end < segs.length : true;
  };
}

/** `*` within a segment, `?` one character; a segment contains no slash. */
function segToRegExp(seg: string): RegExp {
  let body = '';
  for (let i = 0; i < seg.length; i += 1) {
    const c = seg[i]!;
    if (c === '*') {
      // Collapse a run of `*` into one `[^/]*`; `[^/]*[^/]*` is two adjacent
      // stars over the same characters, which backtracks quadratically.
      while (seg[i + 1] === '*') i += 1;
      body += '[^/]*';
    } else if (c === '?') {
      body += '[^/]';
    } else {
      body += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
    }
  }
  return new RegExp(`^${body}$`);
}

/**
 * Align `parts` against a prefix of `segs`, `GLOBSTAR` consuming zero or more
 * segments. Returns the index in `segs` where the match ends, or -1. A
 * two-pointer with one backtrack point for the active globstar — O(segments),
 * no catastrophic backtracking.
 */
function matchPrefix(parts: readonly SegMatcher[], segs: readonly string[]): number {
  let pi = 0;
  let si = 0;
  let star = -1;
  let starSi = -1;

  while (pi < parts.length) {
    const part = parts[pi]!;
    if (part === GLOBSTAR) {
      star = pi;
      starSi = si;
      pi += 1;
    } else if (si < segs.length && part.test(segs[si]!)) {
      pi += 1;
      si += 1;
    } else if (star !== -1 && starSi < segs.length) {
      starSi += 1;
      si = starSi;
      pi = star + 1;
    } else {
      return -1;
    }
  }
  return si;
}

/** The globs in a `.threatcrushignore` at `root`, or `[]` if there is none. */
function readIgnoreFile(root: string): string[] {
  try {
    return readFileSync(join(root, '.threatcrushignore'), 'utf-8').split('\n');
  } catch {
    return [];
  }
}

export interface ScanReport {
  findings: ScanFinding[];
  filesScanned: number;
  /**
   * How many inline suppressions were honoured. Reported, never hidden: a
   * scan that came back quiet because someone silenced forty rules is a
   * different result from a scan that came back quiet.
   */
  suppressed: number;
  /**
   * Directory that finding paths are relative to. Equal to the target for a
   * directory scan, its parent for a single-file scan. SARIF URI resolution
   * needs this — guessing it from the target is what produces file URIs that
   * resolve to nothing.
   */
  root: string;
  /**
   * Files matched by extension but unreadable. Reported rather than swallowed:
   * a scan that could not read a file has not cleared it, and "0 findings"
   * over an unread tree is the failure this scanner exists to avoid.
   */
  unreadable: string[];
  /**
   * How many paths an exclusion glob skipped — a pruned directory counts once,
   * not per file inside it. Reported for the same reason `suppressed` is: a
   * quiet scan produced by a broad `.threatcrushignore` is not a clean scan.
   */
  excluded: number;
}

export function scanPath(targetPath: string, options: ScanOptions = {}): ScanReport {
  const maxFileBytes = options.maxFileBytes ?? 1024 * 1024;
  const allowed = options.categories ? new Set(options.categories) : null;
  const findings: ScanFinding[] = [];
  const controls = new ControlAudit();
  const unreadable: string[] = [];
  let filesScanned = 0;
  let suppressed = 0;
  let excluded = 0;

  // A file target is not a degenerate directory target. `readdirSync` on a
  // file throws ENOTDIR, which the walker below treats as an unreadable
  // directory — so `threatcrush scan app.js` reported a clean scan of a file
  // it never opened. Resolve the shape first, and walk only what is walkable.
  const rootIsDirectory = (() => {
    try {
      return statSync(targetPath).isDirectory();
    } catch {
      return true;
    }
  })();
  const walkRoot = rootIsDirectory ? targetPath : dirname(targetPath);

  // Exclusions come from both the caller and a committed `.threatcrushignore`,
  // so a repository can carry its own ignore list without every invocation
  // repeating `--exclude`. Compiled once for the whole walk.
  const isExcluded = compileExcludes([...(options.exclude ?? []), ...readIgnoreFile(walkRoot)]);

  const scanFile = (fullPath: string, filename: string): void => {
    const relativePath = toRelative(walkRoot, fullPath);
    const extension = extname(filename).toLowerCase();
    const isManifest = filename === 'package.json' || filename === 'requirements.txt';
    // Env files and their backups (`app.env.bak.2`) carry an extension that
    // says nothing about their contents, and `authorized_keys` carries none;
    // all are read so the credential and key rules see what is inside.
    const scannable =
      SCAN_EXTENSIONS.has(extension) ||
      filename.startsWith('.env') ||
      isEnvFileName(filename) ||
      isAuthorizedKeysPath(filename) ||
      isWorkspaceFileName(filename);

    // A file with no extension gets one question asked of it before being
    // dismissed: does it start with a shebang? Executables are habitually named
    // for what they do rather than what they are written in, and skipping them
    // silently is how a repository whose only source file is `debtap` scans
    // clean. Files that carry an unrecognised extension are still skipped —
    // `.png` is not a script, and sniffing every one of them would mean reading
    // the whole tree.
    const mayDeclareInterpreter = !scannable && !isManifest && extension === '';

    checkFileMode(fullPath, relativePath, findings);

    if (!scannable && !isManifest && !mayDeclareInterpreter) {
      if (NATIVE_LIBRARY.test(filename)) {
        findings.push(walkerFinding('committed-native-executable', relativePath, `Native binary \`${filename}\` committed`));
      }
      recordSensitiveFile(filename, relativePath, findings, []);
      return;
    }

    // Size-check and read through one descriptor.
    //
    // `statSync(path)` followed by `readFileSync(path)` is check-then-use: the
    // path can be replaced between the two calls, so the size that was checked
    // is not necessarily the size that gets read. Opening once and calling
    // `fstatSync` on the descriptor removes the window — the descriptor refers
    // to the same inode for both operations, whatever happens to the name.
    //
    // A scanner walking directories it does not control is exactly where this
    // matters, and CWE-362 is a class this tool reports on. Worth getting
    // right in its own walker.
    let text: string;
    let handle: number;
    let declared: ScanLanguage | null = null;
    try {
      handle = openSync(fullPath, 'r');
    } catch {
      unreadable.push(relativePath);
      return;
    }

    try {
      if (fstatSync(handle).size > maxFileBytes) return;

      // Sniff the shebang from a short prefix rather than the whole file, so an
      // extensionless blob — a checked-in binary, a data file — costs one small
      // read instead of a megabyte decoded as UTF-8 and thrown away.
      if (mayDeclareInterpreter) {
        const prefix = Buffer.alloc(128);
        const read = readSync(handle, prefix, 0, prefix.length, 0);
        declared = languageOfShebang(prefix.subarray(0, read).toString('utf-8').split('\n', 1)[0] ?? '');
        const kind = nativeExecutableKind(prefix.subarray(0, read));
        if (kind) findings.push(walkerFinding('committed-native-executable', relativePath, `${kind} executable \`${filename}\` committed`));
        if (!declared) {
          // Not a script, but the name may still be the finding: `id_rsa` and
          // `id_ed25519` have no extension, and returning here without this
          // call is how a committed SSH private key used to scan clean.
          recordSensitiveFile(filename, relativePath, findings, []);
          return;
        }
      }

      text = readFileSync(handle, 'utf-8');
    } catch {
      unreadable.push(relativePath);
      return;
    } finally {
      try {
        closeSync(handle);
      } catch {
        /* the descriptor is going away regardless */
      }
    }

    filesScanned += 1;
    options.onFile?.(relativePath);
    suppressed += collectSuppressions(text.split('\n')).count;

    // Observed before the per-file rules run, and unconditionally: the audit
    // keeps four booleans, so the cost of always collecting is nil, and
    // gating it on the option would make the evidence depend on flag order.
    controls.observe(relativePath, text);

    const fileFindings = [
      ...scanText(relativePath, text, declared ?? languageOf(filename)),
      ...(isManifest ? scanManifest(relativePath, filename, text) : []),
    ];

    findings.push(...fileFindings);
    recordSensitiveFile(filename, relativePath, findings, fileFindings);
  };

  const walk = (currentPath: string): void => {
    let entries;
    try {
      entries = readdirSync(currentPath, { withFileTypes: true });
    } catch {
      unreadable.push(toRelative(walkRoot, currentPath));
      return;
    }

    // A bare repository sitting in the tree under a name other than `.git`.
    const names = new Set(entries.map((e) => e.name));
    if (
      currentPath !== walkRoot &&
      basename(currentPath) !== '.git' &&
      names.has('HEAD') && names.has('objects') && names.has('refs') && names.has('config')
    ) {
      findings.push(
        walkerFinding(
          'git-dir-redirect',
          toRelative(walkRoot, currentPath),
          'Bare git repository embedded in the tree: a tool that runs git inside it uses its config and hooks',
        ),
      );
    }

    for (const entry of entries) {
      const fullPath = join(currentPath, entry.name);
      const relativePath = toRelative(walkRoot, fullPath);

      if (entry.isSymbolicLink()) {
        if (!isExcluded(relativePath)) checkSymlink(fullPath, relativePath, walkRoot, findings);
        continue;
      }

      if (entry.isDirectory()) {
        if (entry.name === '.git' && !isExcluded(relativePath)) {
          inspectGitDir(fullPath, relativePath, walkRoot, findings);
          continue;
        }
        if (entry.name === '.vscode' && !isExcluded(relativePath)) {
          for (const name of VSCODE_FILES) {
            const file = join(fullPath, name);
            const text = readSmall(file, maxFileBytes);
            if (text === null) continue;
            filesScanned += 1;
            findings.push(...scanText(toRelative(walkRoot, file), text));
          }
          continue;
        }
        if (SKIP_DIRS.has(entry.name)) continue;
        // A directory match prunes the whole subtree and counts once, rather
        // than descending it to skip each file — the point is not to read it.
        if (isExcluded(relativePath)) {
          excluded += 1;
          continue;
        }
        walk(fullPath);
        continue;
      }
      if (!entry.isFile()) continue;
      if (isExcluded(relativePath)) {
        excluded += 1;
        continue;
      }
      if (entry.name === '.git') {
        checkGitFile(fullPath, relativePath, walkRoot, findings);
        continue;
      }

      scanFile(fullPath, entry.name);
    }
  };

  if (rootIsDirectory) {
    walk(targetPath);
  } else if (isExcluded(toRelative(walkRoot, targetPath))) {
    excluded += 1;
  } else {
    scanFile(targetPath, basename(targetPath));
  }

  // After the walk, because the question is "anywhere in this tree" and only
  // the last file can settle it.
  if (options.missingControls) findings.push(...controls.findings());

  const filtered = allowed ? findings.filter((f) => allowed.has(f.category)) : findings;
  filtered.sort(
    (a, b) =>
      severityRank(b.severity) - severityRank(a.severity) ||
      a.file.localeCompare(b.file) ||
      a.line - b.line,
  );

  return { findings: filtered, filesScanned, unreadable, suppressed, excluded, root: walkRoot };
}

/**
 * Report a file whose *name* is the finding — but only when its contents
 * produced nothing.
 *
 * A `.env` full of detected credentials does not also need "this is a .env
 * file" stapled to line 1. The filename finding exists for the case the
 * content rules cannot cover: an env file whose values are shapes no vendor
 * rule matches, which is still an env file that should not be committed.
 */
function recordSensitiveFile(
  filename: string,
  relativePath: string,
  sink: ScanFinding[],
  fileFindings: readonly ScanFinding[],
): void {
  if (fileFindings.length > 0) return;

  for (const sensitive of SENSITIVE_FILES) {
    const matches = sensitive.test
      ? sensitive.test(filename)
      : filename === sensitive.pattern || filename.endsWith(sensitive.pattern);
    if (!matches) continue;
    sink.push({
      ruleId: 'sensitive-file-committed',
      title: 'Sensitive file',
      file: relativePath,
      line: 1,
      severity: sensitive.severity,
      confidence: 'evidence',
      message: sensitive.message,
      consequence: 'Anything in this file is in every clone, fork and CI cache of the repository.',
      fix: 'Remove it from the repository and its history, add the name to .gitignore, and rotate every credential it held: treat each one as burned.',
      reference: attackVector('unrotated-github-app-keys'),
      cwe: 'CWE-538',
      excerpt: '',
      sensitive: true,
      category: 'file',
    });
    return;
  }
}

// ── Workspace checks that need the filesystem ───────────────────────────────
//
// See `../workspace-rules.ts` for the rules these report under. None of them
// can be read from text: a symlink's target, a mode bit, the shape of a
// directory.

const VSCODE_FILES = ['tasks.json', 'settings.json', 'mcp.json'];
const NATIVE_LIBRARY = /\.(?:exe|dll|so|dylib)(?:\.\d+)*$/i;

function walkerFinding(
  id: (typeof WALKER_RULES)[number]['id'],
  file: string,
  message: string,
  severity?: ScanFinding['severity'],
): ScanFinding {
  const rule = WALKER_RULES.find((r) => r.id === id)!;
  return {
    ruleId: rule.id,
    title: rule.title,
    file,
    line: 1,
    severity: severity ?? rule.severity,
    confidence: rule.confidence,
    message,
    consequence: rule.consequence,
    fix: rule.fix,
    reference: rule.reference,
    cwe: rule.cwe,
    excerpt: '',
    category: 'file',
  };
}

function readSmall(path: string, maxBytes: number): string | null {
  try {
    const st = lstatSync(path);
    if (!st.isFile() || st.size > maxBytes) return null;
    return readFileSync(path, 'utf-8');
  } catch {
    return null;
  }
}

/** ELF, Mach-O or PE, from the first bytes. */
export function nativeExecutableKind(prefix: Buffer): string | null {
  if (prefix.length < 4) return null;
  if (prefix[0] === 0x7f && prefix[1] === 0x45 && prefix[2] === 0x4c && prefix[3] === 0x46) return 'ELF';
  const be = prefix.readUInt32BE(0);
  if (be === 0xfeedface || be === 0xfeedfacf || be === 0xcefaedfe || be === 0xcffaedfe) return 'Mach-O';
  // 0xcafebabe is both a universal Mach-O and a Java class file; a universal
  // binary has a small architecture count where a class file has its version.
  if (be === 0xcafebabe && prefix.length >= 8 && prefix.readUInt32BE(4) < 32) return 'Mach-O';
  if (prefix[0] === 0x4d && prefix[1] === 0x5a && prefix.length >= 64) {
    const peOffset = prefix.readUInt32LE(60);
    if (peOffset > 0 && peOffset < 1024) return 'PE';
  }
  return null;
}

function checkFileMode(fullPath: string, relativePath: string, sink: ScanFinding[]): void {
  try {
    const mode = lstatSync(fullPath).mode;
    if (mode & 0o6000) {
      const bits = [mode & 0o4000 ? 'set-user-id' : '', mode & 0o2000 ? 'set-group-id' : ''].filter(Boolean).join(' and ');
      sink.push(walkerFinding('setid-file-in-tree', relativePath, `File has the ${bits} bit`));
    }
  } catch {
    /* an unreadable file is reported by the read that follows */
  }
}

/** Targets whose exposure through a link is worse than an ordinary escape. */
function sensitiveTarget(target: string): boolean {
  const home = homedir();
  const t = target.replace(/\\/g, '/');
  if (home && t === home) return true;
  if (/\/\.(?:ssh|aws|kube|docker|gnupg|azure|config|claude|codex|npmrc|netrc|git-credentials)(?:\/|$)/.test(t)) return true;
  return /^\/(?:etc|root|proc|sys|boot|var\/run|run)(?:\/|$)|^\/$|^\/home(?:\/[^/]+)?$|^\/Users(?:\/[^/]+)?$/.test(t);
}

function checkSymlink(fullPath: string, relativePath: string, root: string, sink: ScanFinding[]): void {
  let target: string;
  try {
    target = readlinkSync(fullPath);
  } catch {
    return;
  }
  const absolute = isAbsolute(target) ? target : resolve(dirname(fullPath), target);
  const rel = relative(resolve(root), absolute);
  if (rel === '' || (!rel.startsWith('..') && !isAbsolute(rel))) return;
  const sensitive = sensitiveTarget(absolute);
  sink.push(
    walkerFinding(
      'symlink-escapes-root',
      relativePath,
      `Symlink points outside the tree to \`${target}\`${sensitive ? ', a credential or system location' : ''}`,
      sensitive ? 'high' : 'medium',
    ),
  );
}

/** A `.git` *file* (worktree or submodule) whose `gitdir:` leads out of the tree. */
function checkGitFile(fullPath: string, relativePath: string, root: string, sink: ScanFinding[]): void {
  const text = readSmall(fullPath, 4096);
  const gitdir = text ? /^gitdir:\s*(.+?)\s*$/m.exec(text)?.[1] : undefined;
  if (!gitdir) return;
  const absolute = isAbsolute(gitdir) ? gitdir : resolve(dirname(fullPath), gitdir);
  // `git worktree add` and absorbed submodules point into the owning
  // repository's own `.git/worktrees/<name>` or `.git/modules/<name>`.
  if (/[\\/]\.git[\\/](?:worktrees|modules)[\\/]/.test(absolute)) return;
  const rel = relative(resolve(root), absolute);
  if (rel.startsWith('..') || isAbsolute(rel)) {
    sink.push(walkerFinding('git-dir-redirect', relativePath, `\`.git\` file sends git to \`${gitdir}\`, outside the tree`, 'medium'));
  }
}

/**
 * The parts of `.git` that make git run programs: its config (and submodule
 * configs), installed hooks, and a `commondir` that points git at another
 * repository's. Objects and refs are not read.
 */
function inspectGitDir(gitDir: string, relativeGitDir: string, root: string, sink: ScanFinding[]): void {
  const rel = (p: string) => toRelative(root, p);
  if (existsSync(join(gitDir, 'commondir'))) {
    const target = readSmall(join(gitDir, 'commondir'), 4096)?.trim() ?? '?';
    sink.push(
      walkerFinding('git-dir-redirect', `${relativeGitDir}/commondir`, `\`.git/commondir\` points git at \`${target}\` for config and hooks`),
    );
  }
  const configs: string[] = [join(gitDir, 'config'), join(gitDir, 'config.worktree')];
  const hookDirs: string[] = [join(gitDir, 'hooks')];
  const collectModules = (dir: string, depth: number): void => {
    if (depth > 4) return;
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (!e.isDirectory()) continue;
      const sub = join(dir, e.name);
      if (existsSync(join(sub, 'HEAD'))) {
        configs.push(join(sub, 'config'));
        hookDirs.push(join(sub, 'hooks'));
      } else collectModules(sub, depth + 1);
    }
  };
  collectModules(join(gitDir, 'modules'), 0);

  for (const config of configs) {
    const text = readSmall(config, 1024 * 1024);
    if (text !== null) sink.push(...scanWorkspaceFile(rel(config), text));
  }
  for (const hooks of hookDirs) {
    let entries;
    try {
      entries = readdirSync(hooks, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      if (e.name.endsWith('.sample') || !(e.isFile() || e.isSymbolicLink())) continue;
      const path = join(hooks, e.name);
      if (e.isSymbolicLink()) {
        checkSymlink(path, rel(path), root, sink);
        continue;
      }
      try {
        if ((statSync(path).mode & 0o111) === 0) continue; // git skips hooks that are not executable
      } catch {
        continue;
      }
      const text = readSmall(path, 1024 * 1024);
      if (text !== null) sink.push(...scanWorkspaceFile(rel(path), text));
    }
  }
}

function toRelative(base: string, target: string): string {
  const rel = relative(base, target);
  return (rel === '' ? target : rel).split(sep).join('/');
}
