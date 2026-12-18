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
//
// The walk is also importable (`loadPackages`, `ensureDependenciesBuilt`), for a caller whose workspace is laid out otherwise: the
// monorepo's cutter (`scripts/by-hand/cut-public-snapshot.mjs`) builds a package's siblings the same way before it packs the package.
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

/** The workspace packages in `packageDirs`, by name. */
export function loadPackages(packageDirs) {
    const manifests = new Map();
    for (const dir of packageDirs) {
        const file = join(dir, 'package.json');
        if (!existsSync(file)) continue;
        const manifest = JSON.parse(readFileSync(file, 'utf8'));
        manifests.set(manifest.name, { dir, manifest });
    }
    return manifests;
}

const workspaceDeps = (manifests, { manifest }) => ['dependencies', 'devDependencies', 'peerDependencies']
    .flatMap((field) => Object.keys(manifest[field] ?? {}))
    .filter((name) => manifests.has(name));

/** Builds, depth first, each workspace package `name` depends on that has no `dist/` yet. `name` itself is not built. */
export function ensureDependenciesBuilt(manifests, name, done = new Set()) {
    const ensure = (dep) => {
        if (done.has(dep)) return;
        done.add(dep);
        const entry = manifests.get(dep);
        for (const sub of workspaceDeps(manifests, entry)) ensure(sub);
        if (existsSync(join(entry.dir, 'dist'))) return;
        console.log(`[ensure-built] building ${dep}`);
        execFileSync('npm', ['run', 'build'], { cwd: entry.dir, stdio: 'inherit' });
    };
    for (const dep of workspaceDeps(manifests, manifests.get(name))) ensure(dep);
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    const packagesDir = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'packages');
    const manifests = loadPackages(readdirSync(packagesDir).map((dir) => join(packagesDir, dir)));
    const here = JSON.parse(readFileSync(join(process.cwd(), 'package.json'), 'utf8')).name;
    if (!manifests.has(here)) throw new Error(`${process.cwd()} is not a package of this repository.`);
    ensureDependenciesBuilt(manifests, here);
    if (process.argv.includes('--self') && !existsSync(join(process.cwd(), 'dist'))) {
        console.log(`[ensure-built] building ${here}`);
        execFileSync('npm', ['run', 'build'], { stdio: 'inherit' });
    }
}
