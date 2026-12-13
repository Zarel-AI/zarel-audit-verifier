#!/usr/bin/env node
// Builds what a package's tests and build read from its siblings in this repository, when it is not built yet.
//
// The packages here bundle or import one another through their built `dist/`, and the repository's CI runs each package on its
// own: `npm install`, `npm test`, `npm run build`. On a clean checkout a sibling has no `dist/` yet, so a package's `pretest` runs
// this: it builds, depth first, each workspace package the one it is run in depends on (`dependencies`, `devDependencies`,
// `peerDependencies`), skipping any that already has a `dist/`. With `--self` it builds the package itself too, for a package whose
// own tests load its `dist/`.
//
// Usage, as a package's `pretest`, run in the package's directory: node <repository root>/scripts/ensure-built.mjs [--self]
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const packagesDir = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'packages');
const manifests = new Map();
for (const dir of readdirSync(packagesDir)) {
    const file = join(packagesDir, dir, 'package.json');
    if (!existsSync(file)) continue;
    const manifest = JSON.parse(readFileSync(file, 'utf8'));
    manifests.set(manifest.name, { dir: join(packagesDir, dir), manifest });
}

const workspaceDeps = ({ manifest }) => ['dependencies', 'devDependencies', 'peerDependencies']
    .flatMap((field) => Object.keys(manifest[field] ?? {}))
    .filter((name) => manifests.has(name));

const done = new Set();
function ensure(name, { force = false } = {}) {
    if (done.has(name)) return;
    done.add(name);
    const entry = manifests.get(name);
    for (const dep of workspaceDeps(entry)) ensure(dep);
    if (!force && existsSync(join(entry.dir, 'dist'))) return;
    console.log(`[ensure-built] building ${name}`);
    execFileSync('npm', ['run', 'build'], { cwd: entry.dir, stdio: 'inherit' });
}

const here = JSON.parse(readFileSync(join(process.cwd(), 'package.json'), 'utf8')).name;
if (!manifests.has(here)) throw new Error(`${process.cwd()} is not a package of this repository.`);
for (const dep of workspaceDeps(manifests.get(here))) ensure(dep);
if (process.argv.includes('--self') && !existsSync(join(process.cwd(), 'dist'))) {
    console.log(`[ensure-built] building ${here}`);
    execFileSync('npm', ['run', 'build'], { stdio: 'inherit' });
}
