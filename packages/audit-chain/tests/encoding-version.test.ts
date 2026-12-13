// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Nicolas Moreno
/**
 * The content encoding carries a version. Version 1 is how every row ever written was hashed, so
 * naming it, as NULL or as 1, changes no byte; a version this verifier does not know is refused by name.
 */

import { canonicalEventEncode, ENCODING_VERSION, encodingVersionColumn, encodingVersionOf, UnsupportedEncodingVersionError, type ChainedEventContent } from '../src/index.js';

const CONTENT: ChainedEventContent = {
    tenant_name: 'demo_tenant',
    instance_id: '11111111-1111-1111-1111-111111111111',
    event_type: 'flow.started',
    payload: { a: 1 },
    policy_version: 'v1',
};

const text = (c: ChainedEventContent): string => Buffer.from(canonicalEventEncode(c)).toString('utf8');

describe('encoding version', () => {
    it('names version 1 without moving a byte, whether the column is NULL, absent or 1', () => {
        const bare = text(CONTENT);
        expect(text({ ...CONTENT, encoding_version: null })).toBe(bare);
        expect(text({ ...CONTENT, encoding_version: 1 })).toBe(bare);
        expect(bare).not.toContain('encoding_version');
    });

    it('is the current version for a new event, stored as NULL while that is 1', () => {
        expect(ENCODING_VERSION).toBe(1);
        expect(encodingVersionColumn(ENCODING_VERSION)).toBeNull();
        expect(encodingVersionColumn(2)).toBe(2);
        expect(encodingVersionOf(null)).toBe(1);
        expect(encodingVersionOf(undefined)).toBe(1);
        expect(encodingVersionOf(2)).toBe(2);
    });

    it('refuses a version a later release wrote, naming it and the versions it reads', () => {
        expect(() => canonicalEventEncode({ ...CONTENT, encoding_version: 2 })).toThrow(/encoding version is not one this verifier knows/);
    });

    it('refuses what is no integer version, and never reads a version as a property name', () => {
        for (const odd of ['toString', 'constructor', '__proto__', 1.5, -1, '1']) {
            const refused = ((): unknown => { try { canonicalEventEncode({ ...CONTENT, encoding_version: odd as never }); return undefined; } catch (e) { return e; } })();
            expect(refused).toBeInstanceOf(UnsupportedEncodingVersionError);
        }
    });
});
