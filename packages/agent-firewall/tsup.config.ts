import { defineConfig } from 'tsup';

// The npm build. Workspace consumers (the web app, the CLI) import src/
// directly; the published package ships dist/ with @threatcrush/scan bundled
// in, because that engine is not published on its own.
export default defineConfig({
  entry: { index: 'src/index.ts' },
  format: ['esm', 'cjs'],
  target: 'node20',
  platform: 'node',
  outDir: 'dist',
  clean: true,
  sourcemap: true,
  treeshake: true,
  dts: true,
  noExternal: ['@threatcrush/scan', 'yaml'],
  external: ['@profullstack/ai-providers'],
});
