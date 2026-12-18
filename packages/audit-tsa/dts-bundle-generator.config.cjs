// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Nicolas Moreno
'use strict';

/** The workspace packages this one bundles: the one list, in the manifest, which `lint-an-import-is-declared-by-its-owning-package` reads too. */
const { inlinedAtBuild = [] } = require('./package.json');

/** One declaration bundle: `filePath`'s types, with the packages of `inlinedAtBuild` carried inside, written to `outFile`. `noCheck`: `tsc --noEmit` has typechecked the sources, and a re-check of the output would read it without the `types` the package's own tsconfig names. */
const entry = (filePath, outFile) => ({ filePath, outFile, noCheck: true, libraries: { inlinedLibraries: inlinedAtBuild }, output: { exportReferencedTypes: false } });

/**
 * The declarations of the tarball, bundled by dts-bundle-generator, a declaration bundler whose output is the same on every run
 * (tsup's own `dts` loads modules in parallel and the member order of some unions follows the load timing). tsup builds the JS.
 * A bundle holds no module syntax that differs between `.d.ts` and `.d.mts`, so the two names `exports` gives (`import` and `require`) are the same text, bundled once each.
 */
module.exports = {
    compilationOptions: { preferredConfigPath: 'tsconfig.json', followSymlinks: false },
    entries: [
        entry('src/index.ts', 'dist/index.d.ts'),
        entry('src/index.ts', 'dist/index.d.mts'),
    ],
};
