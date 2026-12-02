// Rewrite the manifest for npm: the workspace points main/exports at src/
// (TypeScript, transpiled by the web app and bundled by the CLI); the
// published package ships the tsup build in dist/. @threatcrush/scan is
// bundled into dist, so it leaves the dependency lists.
import { readFileSync, writeFileSync } from 'node:fs';

const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
pkg.main = './dist/index.cjs';
pkg.module = './dist/index.js';
pkg.types = './dist/index.d.ts';
pkg.exports = {
  '.': {
    import: { types: './dist/index.d.ts', default: './dist/index.js' },
    require: { types: './dist/index.d.cts', default: './dist/index.cjs' },
  },
};
delete pkg.devDependencies;
delete pkg.scripts;
writeFileSync('package.json', `${JSON.stringify(pkg, null, 2)}\n`);
console.log(`prepared ${pkg.name}@${pkg.version} for publish`);
