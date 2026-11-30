/**
 * Source-archive downloads from a self-hosted code forge (Forgejo, Gitea,
 * GitLab, cgit-style mirrors).
 *
 * Every forge will build a zip or tarball of any repository at any ref on
 * request: `GET /<owner>/<repo>/archive/<ref>.zip` on Forgejo/Gitea,
 * `/<group>/<repo>/-/archive/<ref>/<repo>-<ref>.tar.gz` on GitLab. Each one is
 * generated, then cached on disk. A crawler that follows every "Download ZIP"
 * link on every commit page asks for thousands of distinct archives, so no
 * single URL repeats, the 200s are invisible to every error-based rule, and the
 * cache fills the disk (11 GB on one Forgejo, November 2026). Counted here
 * whatever they answered; the forge-archive-* rules decide what is a crawl.
 *
 * Only reads count (GET, HEAD): nothing legitimate POSTs to an archive URL.
 */

const READS = new Set(['GET', 'HEAD']);

const ARCHIVE_EXT = String.raw`(?:zip|tar\.gz|tgz|tar\.bz2|tbz2?|tar\.xz|txz|tar\.zst|tar|bundle)`;

/**
 * `/<owner>/<repo>/archive/<ref>.<ext>` (Forgejo, Gitea, Gogs, GitHub-style
 * `/archive/refs/heads/<branch>.zip`), and GitLab's
 * `/<group>/<repo>/-/archive/<ref>/<name>.<ext>`. The ref may contain slashes.
 */
const ARCHIVE_PATH = new RegExp(
  String.raw`^/[^/?#]+(?:/[^/?#]+)+/(?:-/)?archive/[^?#]+\.${ARCHIVE_EXT}$`,
  'i',
);

export function isForgeArchiveRequest(method: string | undefined, url: string | undefined): boolean {
  if (!method || !url || !READS.has(method.toUpperCase())) return false;
  const q = url.indexOf('?');
  const path = q >= 0 ? url.slice(0, q) : url;
  return ARCHIVE_PATH.test(path);
}

/**
 * The repository an archive URL belongs to (`/owner/repo`), or null. Shown in
 * alerts so the operator knows which repo is being harvested.
 */
export function forgeArchiveRepo(url: string): string | null {
  const q = url.indexOf('?');
  const path = q >= 0 ? url.slice(0, q) : url;
  const m = /^(\/.+?)\/(?:-\/)?archive\//i.exec(path);
  return m ? m[1] : null;
}
