// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Nicolas Moreno
import { replayCustodyObservations, type RecordedCustodyObservation } from '../src/verify-custody-evidence.js';

const SHA_A = 'a'.repeat(64);
const SHA_B = 'b'.repeat(64);
const sections = (over: Partial<RecordedCustodyObservation['sections']> = {}): RecordedCustodyObservation['sections'] => ({
    schema: 's', relation: 'r', acl: 'a', policy: 'p', role: 'o', ...over,
});
const obs = (id: string, over: Partial<RecordedCustodyObservation> = {}): RecordedCustodyObservation => ({
    instanceId: id, hash: 'h1', appliedSha: SHA_A, trigger: 'hourly', sections: sections(), ...over,
});

describe('replayCustodyObservations', () => {
    it('finds nothing in a history that holds still', () => {
        expect(replayCustodyObservations([obs('1'), obs('2'), obs('3')])).toEqual([]);
    });

    it('names the sections that moved when the hash changed with no bootstrap between', () => {
        const findings = replayCustodyObservations([obs('1'), obs('2', { hash: 'h2', sections: sections({ acl: 'x', policy: 'y' }) })]);
        expect(findings).toEqual([{ kind: 'drift', between: ['1', '2'], sections: ['acl', 'policy'] }]);
    });

    it('takes a moved sha recorded as a bootstrap for a declared change, not drift', () => {
        expect(replayCustodyObservations([obs('1'), obs('2', { hash: 'h2', appliedSha: SHA_B, trigger: 'bootstrap' })])).toEqual([]);
    });

    it('refuses a trigger the shas contradict', () => {
        expect(replayCustodyObservations([obs('1'), obs('2', { appliedSha: SHA_B })]))
            .toEqual([{ kind: 'trigger-mismatch', between: ['1', '2'], recorded: 'hourly' }]);
        expect(replayCustodyObservations([obs('1'), obs('2', { trigger: 'bootstrap' })]))
            .toEqual([{ kind: 'trigger-mismatch', between: ['1', '2'], recorded: 'bootstrap' }]);
    });
});
