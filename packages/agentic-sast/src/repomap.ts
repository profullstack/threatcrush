/**
 * Phase 1: repo map + threat model.
 *
 * Built without any model call so it costs the same on a 500-file app and a
 * 50,000-file monorepo: one walk, one regex pass per line, and the existing
 * pattern SAST from @threatcrush/scan. The output decides what the expensive
 * phases read first. A model that reads the wrong 5% of a large repo finds
 * nothing; this is what keeps it reading the right 5%.
 *
 * Signals per file:
 *   - entry points: route decorators, router registrations, view functions,
 *     CLI argument parsers, serverless handlers
 *   - sources: request params/body/headers/cookies, uploaded files, argv, env
 *     read inside handlers
 *   - sinks: SQL execution, shell, eval, deserialisation, templates, file
 *     paths, outbound URLs, redirects, crypto and auth primitives
 *   - pattern SAST hits
 *   - local import edges, so a sink two files away from a route still ranks
 */
import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { join, posix, relative, sep, extname, basename } from 'node:path';
import { SKIP_DIRS, isDocPath, isTestPath, languageOf } from '@threatcrush/scan';
import { compileExcludes, scanPath } from '@threatcrush/scan/node';
import type { FileInfo, ThreatModel } from './types';

/** Source code we send to a model. Config/markup is covered by pattern SAST. */
export const CODE_EXTENSIONS = new Set([
  '.py', '.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts',
  '.rb', '.go', '.java', '.kt', '.scala', '.php', '.cs', '.rs',
  '.c', '.cc', '.cpp', '.h', '.hpp', '.swift', '.vue', '.svelte',
  '.html', '.htm', '.jinja', '.jinja2', '.j2', '.ejs', '.erb', '.hbs', '.twig',
]);

const MAX_FILE_BYTES = 512 * 1024;
const MAX_LINE = 400;

interface Signal {
  re: RegExp;
  kind: string;
}

const ENTRY: RegExp[] = [
  /@(?:app|bp|blueprint|router|api|route[rs]?)\.(?:route|get|post|put|patch|delete|websocket)\s*\(/i,
  /@(?:Get|Post|Put|Patch|Delete|RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping)\b/,
  /\b(?:app|router|server|api)\.(?:get|post|put|patch|delete|all|use|route)\s*\(\s*['"`/]/,
  /\bdef\s+\w+\s*\(\s*(?:self\s*,\s*)?request\b/,
  /\burlpatterns\s*=/,
  /\b(?:path|re_path|url)\s*\(\s*r?['"]/,
  /\bhttp\.HandleFunc\s*\(|\bfunc\s+\w+\s*\(\s*w\s+http\.ResponseWriter/,
  /\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE|handler|loader|action)\b/,
  /\bexports\.handler\s*=|\bdef\s+(?:lambda_)?handler\s*\(\s*event\b/,
  /\bclass\s+\w+\s*\([^)]*(?:View|APIView|ViewSet|Resource|RequestHandler)\b/,
  /\bargparse\.ArgumentParser\b|\bprocess\.argv\b|\bsys\.argv\b|\bcommander\b/,
  /\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b/,
  /@(?:strawberry|graphene|Query|Mutation)\b|\bresolve_\w+\s*\(/,
  /@WebServlet\b|\bvoid\s+do(?:Get|Post|Put|Delete)\s*\(\s*HttpServletRequest\b|@(?:Controller|RestController)\b/,
];

const SOURCES: RegExp[] = [
  /\brequest\.(?:args|form|values|json|data|files|cookies|headers|GET|POST|FILES|COOKIES|META|body|query_params|path_params|get_json|params)\b/,
  /\breq\.(?:query|body|params|headers|cookies|files|file|url|originalUrl|path)\b/,
  /\bctx\.(?:query|request|params|cookies)\b/,
  /\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b/,
  /\b(?:searchParams|URLSearchParams|location\.(?:search|hash|href))\b/,
  /\br\.(?:URL\.Query|FormValue|PostFormValue|Header\.Get)\b/,
  /\b(?:sys\.argv|process\.argv|input\s*\()/,
  /\bself\.get_(?:argument|query_argument|body_argument|cookie)\s*\(/,
  /\b(?:Query|Body|Form|Header|Cookie|File)\s*\(/,
  /\bevent\[['"](?:body|queryStringParameters|pathParameters|headers)['"]\]/,
  /\bgetParameter\s*\(|@RequestParam\b|@PathVariable\b|@RequestBody\b/,
  // Java servlet / Spring request reads.
  /\b(?:getParameter(?:Values|Map|Names)?|getHeaders?|getHeaderNames|getCookies|getQueryString|getInputStream|getReader|getPathInfo|getRequestURI)\s*\(/,
];

const SINKS: Signal[] = [
  { kind: 'sql', re: /\.(?:execute|executemany|executescript|raw|extra|query|exec)\s*\(\s*(?:f['"]|['"][^'"]*['"]\s*(?:%|\+|\.format)|\w+\s*\+|`)/ },
  { kind: 'sql', re: /\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]{0,80}['"]\s*(?:%|\+|\.format\b)|\bf['"](?:SELECT|INSERT|UPDATE|DELETE)\b/i },
  { kind: 'sql', re: /\b(?:cursor|conn|connection|db|session)\.execute\s*\(|\.raw\s*\(|RawSQL\s*\(|\btext\s*\(\s*f['"]|\$wpdb->query|mysqli_query|->query\s*\(/ },
  { kind: 'command', re: /\b(?:os\.system|os\.popen|subprocess\.(?:call|run|Popen|check_output|check_call|getoutput|getstatusoutput)|commands\.getoutput|child_process|execSync|spawnSync|exec\s*\(|shell_exec|passthru|proc_open|Runtime\.getRuntime\(\)\.exec|exec\.Command)\b/ },
  { kind: 'code-eval', re: /\b(?:eval|exec|compile)\s*\(|\bnew\s+Function\s*\(|\bsetTimeout\s*\(\s*['"`]|\bvm\.run\w*\s*\(|\bassert\s*\(\s*\$/ },
  { kind: 'deserialize', re: /\b(?:pickle|cPickle|dill|shelve|marshal)\.loads?\s*\(|\byaml\.(?:load|unsafe_load|load_all)\s*\(|\bjsonpickle\.decode\s*\(|\bunserialize\s*\(|ObjectInputStream|node-serialize|\.unserialize\s*\(/ },
  { kind: 'template', re: /\brender_template_string\s*\(|\bTemplate\s*\(\s*[a-z_]|\bJinja2?\b.*from_string|\bmark_safe\s*\(|\|\s*safe\b|\bdangerouslySetInnerHTML\b|\.innerHTML\s*=|\bv-html\b|\{\{\{|<%-|\bMarkup\s*\(|autoescape\s*=\s*False|\bHttpResponse\s*\(\s*f?['"][^'"]*<|\bres\.send\s*\(\s*['"`]?[^)]*<|document\.write\s*\(/ },
  { kind: 'path', re: /\b(?:open|send_file|send_from_directory|sendFile|readFile|readFileSync|createReadStream|fopen|file_get_contents|include|require_once|os\.path\.join|FileResponse|unlink|rmtree|os\.remove)\s*\(/ },
  { kind: 'ssrf', re: /\b(?:requests|httpx|urllib\d?|urlopen|aiohttp)\b[.\w]*\s*\(|\bfetch\s*\(\s*[a-z_]|\baxios\.(?:get|post|request)\s*\(|\bhttp\.Get\s*\(|\bcurl_exec\b|\bfile_get_contents\s*\(\s*\$/ },
  { kind: 'redirect', re: /\bredirect\s*\(|\bres\.redirect\s*\(|HttpResponseRedirect\s*\(|header\s*\(\s*['"]Location|window\.location\s*=/ },
  { kind: 'xxe', re: /\b(?:etree\.(?:parse|fromstring|XMLParser)|minidom\.parse|xml\.sax|lxml|XMLReader|DocumentBuilderFactory|libxml_disable_entity_loader|resolve_entities)\b/ },
  { kind: 'crypto', re: /\b(?:md5|sha1|DES|RC4|ECB|random\.random|Math\.random|random\.randint)\b|hashlib\.(?:md5|sha1)\b|verify\s*=\s*False|jwt\.decode\s*\([^)]*(?:verify|algorithms\s*=\s*\[\s*['"]none)/i },
  { kind: 'secret', re: /\b(?:SECRET_KEY|API_KEY|PASSWORD|PASSWD|TOKEN|PRIVATE_KEY|secret|password)\s*[:=]\s*['"][^'"\s]{4,}['"]/ },
  { kind: 'authz', re: /\b(?:is_admin|isAdmin|role|user_id|userId|owner|@login_required|@permission_required|login_required|csrf_exempt|@csrf_exempt|AllowAny|permission_classes|DEBUG\s*=\s*True|debug\s*=\s*True|CORS|Access-Control-Allow-Origin)\b/ },
  // Java: JDBC/Spring SQL, process, files, LDAP, XPath, servlet output, session trust boundary, cookies.
  { kind: 'sql', re: /\.(?:executeQuery|executeUpdate|executeLargeUpdate|addBatch|prepareCall|queryForObject|queryForList|queryForMap|queryForRowSet|batchUpdate|createNativeQuery|createQuery)\s*\(|\bprepareStatement\s*\(\s*\w+\s*[,)]/ },
  { kind: 'command', re: /\bnew\s+ProcessBuilder\s*\(|\.exec\s*\(\s*(?:cmd|args|command)/ },
  { kind: 'path', re: /\bnew\s+(?:java\.io\.)?(?:File|FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile)\s*\(|\b(?:Paths\.get|Path\.of|Files\.(?:newInputStream|newOutputStream|readAllBytes|write|delete))\s*\(/ },
  { kind: 'ldap', re: /\b(?:DirContext|InitialDirContext|LdapContext)\b[^;]*|\.search\s*\(\s*\w*(?:base|filter|dn)\w*/i },
  { kind: 'xpath', re: /\b(?:xpath|XPath)\.(?:evaluate|compile)\s*\(|\bXPathFactory\b/ },
  { kind: 'template', re: /\.getWriter\s*\(\s*\)\s*\.(?:print|println|write|format|printf|append)\s*\(/ },
  { kind: 'trust', re: /\.getSession\s*\(\s*\)\s*\.(?:setAttribute|putValue)\s*\(/ },
  { kind: 'cookie', re: /\bnew\s+(?:javax\.servlet\.http\.)?Cookie\s*\(|\.setSecure\s*\(\s*false|\bSet-Cookie\b/ },
  { kind: 'crypto', re: /\b(?:Cipher|MessageDigest|KeyGenerator)\.getInstance\s*\(|\bnew\s+(?:java\.util\.)?Random\s*\(/ },
  { kind: 'upload', re: /\b(?:save|write)\s*\(\s*os\.path\.join|\.save\s*\(\s*(?:os\.path\.join|f['"])|secure_filename|multer|move_uploaded_file/ },
];

/** Local import specifiers per language. Unresolvable ones are ignored. */
const IMPORTS: RegExp[] = [
  /^\s*from\s+(\.{0,3}[\w.]*)\s+import\b/,
  /^\s*import\s+([\w.]+)/,
  /\bfrom\s+['"](\.{1,2}\/[^'"]+)['"]/,
  /\brequire\s*\(\s*['"](\.{1,2}\/[^'"]+)['"]\s*\)/,
  /\b(?:include|require)(?:_once)?\s*\(?\s*['"]([^'"]+\.php)['"]/,
];

function walk(root: string, excluded: (p: string) => boolean): string[] {
  const out: string[] = [];
  const stack = [''];
  while (stack.length) {
    const rel = stack.pop()!;
    let entries: string[];
    try {
      entries = readdirSync(join(root, rel));
    } catch {
      continue;
    }
    for (const name of entries) {
      const childRel = rel ? `${rel}/${name}` : name;
      if (excluded(childRel)) continue;
      let st;
      try {
        st = statSync(join(root, childRel));
      } catch {
        continue;
      }
      if (st.isDirectory()) {
        if (SKIP_DIRS.has(name) || name.startsWith('.')) continue;
        stack.push(childRel);
      } else if (st.isFile() && CODE_EXTENSIONS.has(extname(name).toLowerCase()) && st.size <= MAX_FILE_BYTES) {
        out.push(childRel);
      }
    }
  }
  return out.sort();
}

function readIgnore(root: string): string[] {
  const p = join(root, '.threatcrushignore');
  if (!existsSync(p)) return [];
  try {
    return readFileSync(p, 'utf-8').split('\n');
  } catch {
    return [];
  }
}

function langFor(file: string): string {
  const ext = extname(file).toLowerCase();
  if (['.html', '.htm', '.jinja', '.jinja2', '.j2', '.hbs', '.twig'].includes(ext)) return 'template';
  const l = languageOf(basename(file));
  return l === 'other' ? ext.slice(1) || 'other' : l;
}

const VENDOR_DIR = /(?:^|\/)(?:vendor|vendors|third[_-]?party|external|bower_components|jspm_packages|wwwroot\/lib|static\/(?:jquery|bootstrap|js\/lib|js\/vendor|lib|libs|plugins)|assets\/(?:vendor|lib|libs|plugins)|public\/(?:vendor|lib|libs))\//i;
const VENDOR_NAME = /^(?:jquery|bootstrap|angular|react(?:-dom)?|vue|lodash|underscore|backbone|moment|d3|chart|highlight|popper|codemirror|ace|graphiql|swagger-ui|prism|socket\.io|axios|handlebars|mustache|knockout|ember|require|modernizr|polyfill|tinymce|ckeditor|marked|showdown|dompurify|sweetalert2?|select2|datatables|fontawesome|leaflet|three|pdf|zepto|mootools|prototype|dojo|ext-all)(?:[.-][\w.-]*)?\.(?:js|mjs|css)$/i;

function lines_head(text: string): string {
  return text.slice(0, 300);
}

/** A third-party library copied into the repository, not the application's own code. */
export function isVendored(path: string, head = ''): boolean {
  if (VENDOR_DIR.test(path)) return true;
  if (VENDOR_NAME.test(path.split('/').pop() ?? '')) return true;
  // Library banners: `/*! jQuery v3.6.0 | (c) OpenJS Foundation */`, `/** @license React`.
  return /^\s*\/\*[!*]\s*(?:@license\b|[\w.-]+\s+v?\d+\.\d+)/.test(head);
}

/** Turn an import specifier into a repo-relative path if it is a local file. */
export function resolveImport(fromFile: string, spec: string, known: Set<string>): string | null {
  const dir = posix.dirname(fromFile);
  const candidates: string[] = [];
  if (spec.startsWith('./') || spec.startsWith('../')) {
    const base = posix.normalize(posix.join(dir, spec));
    for (const ext of ['', '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '/index.ts', '/index.js', '.php']) {
      candidates.push(base + ext);
    }
  } else if (/^\.{0,3}[\w.]+$/.test(spec)) {
    // Python: `.models`, `..utils.db`, `app.models`
    const dots = /^\.*/.exec(spec)![0].length;
    const rest = spec.slice(dots).replace(/\./g, '/');
    let base = dir;
    for (let i = 1; i < dots; i += 1) base = posix.dirname(base);
    const roots = dots ? [base] : ['', dir];
    for (const r of roots) {
      const p = rest ? (r && r !== '.' ? `${r}/${rest}` : rest) : r;
      candidates.push(`${p}.py`, `${p}/__init__.py`);
    }
  } else {
    candidates.push(posix.normalize(posix.join(dir, spec)));
  }
  for (const c of candidates) {
    const n = c.replace(/^\.\//, '');
    if (known.has(n)) return n;
  }
  return null;
}

export interface MapOptions {
  exclude?: readonly string[];
  includeTests?: boolean;
  /** Run the pattern SAST engine too (default true). */
  sast?: boolean;
}

export function buildThreatModel(root: string, opts: MapOptions = {}): ThreatModel {
  const excluded = compileExcludes([...(opts.exclude ?? []), ...readIgnore(root)]);
  const paths = walk(root, excluded);
  const known = new Set(paths);
  const files: FileInfo[] = [];
  const sinkCounts: Record<string, number> = {};
  const languages: Record<string, number> = {};
  let loc = 0;

  for (const path of paths) {
    let text: string;
    try {
      text = readFileSync(join(root, path), 'utf-8');
    } catch {
      continue;
    }
    if (text.includes('\u0000')) continue;
    const lines = text.split('\n');
    const info: FileInfo = {
      path,
      language: langFor(path),
      loc: lines.length,
      bytes: text.length,
      isTest: isTestPath(path),
      // Third-party libraries copied into the tree (jquery.js, bootstrap.bundle.js)
      // are full of innerHTML/eval and would otherwise eat the whole budget.
      isDoc: isDocPath(path) || isVendored(path, lines_head(text)),
      entryLines: [],
      sourceLines: [],
      sinkLines: [],
      sastLines: [],
      imports: [],
      priority: 0,
      reachable: false,
    };
    // Minified bundles are not reviewable source.
    const avg = text.length / Math.max(1, lines.length);
    if (avg > 300) continue;
    const imports = new Set<string>();
    for (let i = 0; i < lines.length; i += 1) {
      const raw = lines[i];
      if (raw.length === 0) continue;
      const line = raw.length > MAX_LINE ? raw.slice(0, MAX_LINE) : raw;
      const n = i + 1;
      if (ENTRY.some((re) => re.test(line))) info.entryLines.push(n);
      if (SOURCES.some((re) => re.test(line))) info.sourceLines.push(n);
      for (const s of SINKS) {
        if (s.re.test(line)) {
          info.sinkLines.push({ line: n, kind: s.kind });
          sinkCounts[s.kind] = (sinkCounts[s.kind] ?? 0) + 1;
          break;
        }
      }
      for (const re of IMPORTS) {
        const m = re.exec(line);
        if (m) {
          const r = resolveImport(path, m[1], known);
          if (r && r !== path) imports.add(r);
        }
      }
    }
    info.imports = [...imports];
    languages[info.language] = (languages[info.language] ?? 0) + info.loc;
    loc += info.loc;
    files.push(info);
  }

  if (opts.sast !== false) {
    try {
      const report = scanPath(root, { exclude: opts.exclude, categories: ['code', 'secret'] });
      const byPath = new Map(files.map((f) => [f.path, f]));
      for (const f of report.findings) {
        const info = byPath.get(f.file);
        if (info) info.sastLines.push({ line: f.line, ruleId: f.ruleId, cwe: f.cwe });
      }
    } catch {
      /* pattern SAST is a ranking signal only; a failure must not stop the scan */
    }
  }

  // Reachability: breadth-first from every file with an entry point.
  const byPath = new Map(files.map((f) => [f.path, f]));
  const queue = files.filter((f) => f.entryLines.length > 0).map((f) => f.path);
  const seen = new Set(queue);
  while (queue.length) {
    const p = queue.shift()!;
    const f = byPath.get(p);
    if (!f) continue;
    f.reachable = true;
    for (const imp of f.imports) {
      if (!seen.has(imp)) {
        seen.add(imp);
        queue.push(imp);
      }
    }
  }

  for (const f of files) f.priority = scoreFile(f);

  const entryPoints = files
    .flatMap((f) => f.entryLines.slice(0, 20).map((line) => ({ file: f.path, line })))
    .slice(0, 400);
  const codeFiles = files.filter((f) => !f.isTest && !f.isDoc);
  const totals = {
    files: files.length,
    loc,
    codeFiles: codeFiles.length,
    codeLoc: codeFiles.reduce((a, f) => a + f.loc, 0),
  };

  return {
    root,
    files,
    totals,
    languages,
    entryPoints,
    sinkCounts,
    summary: summarize(files, languages, sinkCounts, entryPoints.length),
  };
}

/**
 * Rank a file for review. Sinks and pattern hits dominate, input sources and
 * entry points add, reachability from an entry point multiplies, tests and
 * docs sink to the bottom. Size gives a small boost (more code, more chances)
 * but is log-scaled so a 10k-line generated file cannot win on size alone.
 */
export function scoreFile(f: FileInfo): number {
  const sinks = Math.min(f.sinkLines.length, 20);
  const sast = Math.min(f.sastLines.length, 10);
  const sources = Math.min(f.sourceLines.length, 20);
  const entries = Math.min(f.entryLines.length, 20);
  let s = sinks * 3 + sast * 4 + sources * 2 + entries * 2;
  // A sink and a source in the same file is the shape of most injection bugs.
  if (sinks > 0 && sources > 0) s *= 1.6;
  if (f.reachable) s *= 1.3;
  s += Math.log2(1 + f.loc) * 0.5;
  if (f.language === 'template') s *= 0.6;
  if (f.isTest || f.isDoc) s *= 0.1;
  return Math.round(s * 100) / 100;
}

function summarize(
  files: FileInfo[],
  languages: Record<string, number>,
  sinkCounts: Record<string, number>,
  entryCount: number,
): string {
  const langs = Object.entries(languages)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 4)
    .map(([l, n]) => `${l} (${n} LOC)`)
    .join(', ');
  const sinks = Object.entries(sinkCounts)
    .sort((a, b) => b[1] - a[1])
    .map(([k, n]) => `${k}:${n}`)
    .join(', ');
  const top = [...files]
    .filter((f) => f.entryLines.length > 0 && !f.isTest)
    .sort((a, b) => b.entryLines.length - a.entryLines.length)
    .slice(0, 8)
    .map((f) => f.path)
    .join(', ');
  return [
    `Languages: ${langs || 'unknown'}.`,
    `${entryCount} entry point(s) (routes/handlers/CLI) found${top ? `, mainly in ${top}` : ''}.`,
    `Trust boundary: anything read from HTTP requests (params, body, headers, cookies, uploads), CLI arguments and stored data an attacker can write is untrusted.`,
    `Sink sites by class: ${sinks || 'none detected'}.`,
  ].join(' ');
}

/** For tests and the bench: path helpers that tolerate Windows separators. */
export function toPosix(p: string): string {
  return p.split(sep).join('/');
}

export function relPath(root: string, abs: string): string {
  return toPosix(relative(root, abs));
}
