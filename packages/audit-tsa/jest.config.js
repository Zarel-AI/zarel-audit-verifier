// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Nicolas Moreno
module.exports = {
    preset: 'ts-jest',
    // asn1js 4 and pkijs 4 ship ESM only, and jest runs CommonJS: they and what they import are compiled by ts-jest too
    // (allowJs in tsconfig.jest.json) instead of being skipped as node_modules.
    transform: {
        '^.+\\.[cm]?[jt]sx?$': ['ts-jest', { tsconfig: '<rootDir>/tsconfig.jest.json' }],
    },
    transformIgnorePatterns: ['/node_modules/(?!(?:asn1js|pkijs|@peculiar/utils|bytestreamjs|@noble/hashes)/)'],
    testEnvironment: 'node',
    roots: ['<rootDir>/src', '<rootDir>/tests'],
    testMatch: ['**/*.test.ts'],
    moduleFileExtensions: ['ts', 'js', 'json'],
    moduleNameMapper: {
        '^(\\.{1,2}/.*)\\.js$': '$1',
    },
    collectCoverageFrom: [
        'src/**/*.ts',
        '!src/**/*.d.ts',
    ],
    passWithNoTests: true,
};
