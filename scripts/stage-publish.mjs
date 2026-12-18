#!/usr/bin/env node
// Stages every public package of this repository whose version is not on npm yet, or, with `--dry`, proves it could.
//
// ONE definition of the publish path: the `publish` job of the shared CI runs it, and the dry run that cuts a snapshot out of the
// development repository runs it with `--dry` on a clean checkout, so what that dry run proves is what the job will do.
//
// For each package under `packages/`, in name order:
// - a `private` package is skipped: the packages that bundle it carry it, and npm refuses to publish it;
// - (staging only) a version already on npm is skipped;
// - it is installed the way the tests install it (one workspace of the root's tree when the root has a workspace file, its own
//   directory otherwise, `--engine-strict`), and what its `prepack` build reads from its siblings is built first, by the same
//   `ensure-built.mjs` the tests' `pretest` runs;
// - staged: `npm stage publish --provenance --access public`, which runs `prepack`. npm's refusal to stage a version twice (E409) is
//   read as "already staged and awaiting approval", because this workflow's OIDC token cannot `npm stage list`. Then the tag
//   `<name without scope>-v<version>` is pushed to `origin`. Any other failure exits non-zero.
// - `--dry`: `npm pack` instead, which runs the same `prepack`, and the tarball must hold files. Nothing is staged, tagged or asked of npm.
//
// Usage, from the repository root: node scripts/stage-publish.mjs [--dry]
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const dry = process.argv.includes('--dry');
const hasWorkspaceFile = existsSync(join(root, 'package.json'));

const run = (argv, cwd) => spawnSync(argv[0], argv.slice(1), { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
/** Runs a step that must succeed, showing its output. */
function mustRun(argv, cwd) {
    const res = spawnSync(argv[0], argv.slice(1), { cwd, stdio: 'inherit' });
    if (res.status !== 0) {
        console.error(`[stage-publish] \`${argv.join(' ')}\` failed in ${cwd}`);
        process.exit(res.status ?? 1);
    }
}

for (const dirName of readdirSync(join(root, 'packages')).sort()) {
    const dir = join(root, 'packages', dirName);
    const file = join(dir, 'package.json');
    if (!existsSync(file)) continue;
    const { name, version, private: isPrivate } = JSON.parse(readFileSync(file, 'utf8'));
    if (isPrivate === true) {
        console.log(`${name} is private: it is bundled into the public packages, never published`);
        continue;
    }
    if (!dry && run(['npm', 'view', `${name}@${version}`, 'version'], root).stdout.trim() !== '') {
        console.log(`${name}@${version} is already on npm`);
        continue;
    }
    if (hasWorkspaceFile) mustRun(['npm', 'install', '--no-audit', '--no-fund', '--engine-strict', '--workspace', `packages/${dirName}`], root);
    else mustRun(['npm', 'install', '--no-audit', '--no-fund', '--engine-strict'], dir);
    mustRun(['node', join(root, 'scripts', 'ensure-built.mjs')], dir);

    if (dry) {
        const out = mkdtempSync(join(tmpdir(), 'stage-publish-'));
        mustRun(['npm', 'pack', '--silent', '--pack-destination', out], dir);
        const tarball = readdirSync(out).find((f) => f.endsWith('.tgz'));
        const listing = tarball === undefined ? [] : execFileSync('tar', ['-tzf', join(out, tarball)], { encoding: 'utf8' }).split('\n').filter(Boolean);
        rmSync(out, { recursive: true, force: true });
        if (listing.length <= 1) {
            console.error(`[stage-publish] ${name}@${version} packs no files`);
            process.exit(1);
        }
        console.log(`${name}@${version} packs ${listing.length} files`);
        continue;
    }

    const res = run(['npm', 'stage', 'publish', '--provenance', '--access', 'public'], dir);
    const out = `${res.stdout}${res.stderr}`;
    console.log(out);
    if (res.status === 0) console.log(`${name}@${version} is staged; approve it on npmjs.com to publish it`);
    else if (/code E409/.test(out)) console.log(`${name}@${version} is already staged and awaiting approval on npmjs.com`);
    else process.exit(1);

    const tag = `${name.replace(/^@zarel-ai\//, '')}-v${version}`;
    const listed = spawnSync('git', ['ls-remote', '--exit-code', '--tags', 'origin', `refs/tags/${tag}`], { cwd: root, stdio: 'ignore' });
    if (listed.status === 0) {
        console.log(`tag ${tag} already exists`);
    } else if (listed.status === 2) { // ls-remote's "no such ref"; anything else is a remote that could not answer.
        mustRun(['git', 'tag', tag], root);
        mustRun(['git', 'push', 'origin', tag], root);
    } else {
        process.exit(listed.status ?? 1);
    }
}
