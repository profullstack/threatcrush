/**
 * Turn the ranked file list into review chunks.
 *
 * A file larger than one chunk is cut into overlapping windows; the windows
 * that contain a sink, a source or a pattern hit inherit the file's priority,
 * the rest get a fraction of it. Small files are packed together, in priority
 * order, so a 40-line view and the 30-line helper it calls are read in one
 * call instead of two.
 */
import type { Chunk, FileInfo, ThreatModel } from './types';

/** chars per token, the usual rough estimate for code. */
export const CHARS_PER_TOKEN = 3.6;

export function estimateTokens(text: string): number {
  return Math.ceil(text.length / CHARS_PER_TOKEN);
}

export interface ChunkOptions {
  maxTokens?: number;
  includeTests?: boolean;
  /** Lines of overlap between windows of one file. */
  overlap?: number;
}

interface Window {
  file: FileInfo;
  startLine: number;
  endLine: number;
  tokens: number;
  priority: number;
}

function windowsFor(f: FileInfo, maxTokens: number, overlap: number): Window[] {
  const tokensPerLine = Math.max(1, f.bytes / CHARS_PER_TOKEN / Math.max(1, f.loc));
  const total = Math.ceil(f.bytes / CHARS_PER_TOKEN);
  if (total <= maxTokens) {
    return [{ file: f, startLine: 1, endLine: f.loc, tokens: total, priority: f.priority }];
  }
  const linesPer = Math.max(40, Math.floor(maxTokens / tokensPerLine));
  const step = Math.max(20, linesPer - overlap);
  const hot = new Set<number>([
    ...f.sinkLines.map((s) => s.line),
    ...f.sastLines.map((s) => s.line),
    ...f.sourceLines,
    ...f.entryLines,
  ]);
  const out: Window[] = [];
  for (let start = 1; start <= f.loc; start += step) {
    const end = Math.min(f.loc, start + linesPer - 1);
    let heat = 0;
    for (const n of hot) if (n >= start && n <= end) heat += 1;
    out.push({
      file: f,
      startLine: start,
      endLine: end,
      tokens: Math.ceil((end - start + 1) * tokensPerLine),
      // A cold window of a hot file is still worth more than nothing, but far less.
      priority: heat > 0 ? f.priority * (0.6 + Math.min(heat, 10) * 0.04) : f.priority * 0.15,
    });
    if (end >= f.loc) break;
  }
  return out;
}

export function buildChunks(model: ThreatModel, opts: ChunkOptions = {}): Chunk[] {
  const maxTokens = opts.maxTokens ?? 3500;
  const overlap = opts.overlap ?? 15;
  const windows: Window[] = [];
  for (const f of model.files) {
    if (!opts.includeTests && (f.isTest || f.isDoc)) continue;
    if (f.loc === 0) continue;
    windows.push(...windowsFor(f, maxTokens, overlap));
  }
  windows.sort((a, b) => b.priority - a.priority || a.file.path.localeCompare(b.file.path) || a.startLine - b.startLine);

  // Greedy packing in priority order: a chunk takes the next window if it fits.
  const chunks: Chunk[] = [];
  let current: Chunk | null = null;
  for (const w of windows) {
    if (!current || current.tokens + w.tokens > maxTokens) {
      current = { id: `c${chunks.length + 1}`, parts: [], tokens: 0, priority: w.priority };
      chunks.push(current);
    }
    current.parts.push({ file: w.file.path, startLine: w.startLine, endLine: w.endLine });
    current.tokens += w.tokens;
  }
  return chunks;
}

/** Render numbered source for a prompt. Lines are clipped so minified code cannot blow the window. */
export function renderLines(lines: string[], startLine: number, endLine: number, marks: Set<number> = new Set()): string {
  const out: string[] = [];
  const end = Math.min(endLine, lines.length);
  for (let n = Math.max(1, startLine); n <= end; n += 1) {
    const text = lines[n - 1] ?? '';
    const mark = marks.has(n) ? '>>' : '  ';
    out.push(`${mark}${String(n).padStart(5)} | ${text.length > 240 ? `${text.slice(0, 240)} …` : text}`);
  }
  return out.join('\n');
}
