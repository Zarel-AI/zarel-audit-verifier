// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Nicolas Moreno
/**
 * The custody chain's segment a tenant's bundle carries (ADR-0154): a clean segment verifies, and each
 * way it can be broken is refused with its reason — a tampered event, a checkpoint signed by a key of another
 * purpose, a replay that finds drift, a comparison the bundle's own tenant is named in.
 */

import { generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import {
    verifyCustodyEvidence,
    verifyChain,
    chainHash,
    buildCheckpointMessage,
    CUSTODY_CHAIN_TENANT,
    type ChainedEventContent,
    type VerifierEventRow,
    type VerifierCheckpoint,
    type TrustKey,
    type CheckpointSignable,
} from '../src/index.js';

const SPKI_PREFIX_LEN = 12;
const SHA_A = 'a'.repeat(64);
const SHA_B = 'b'.repeat(64);
const SECTIONS = { schema: 's', relation: 'r', acl: 'a', policy: 'p', role: 'o' };

function makeKey(purpose: string, kid = 'k_custody'): { trust: TrustKey; sign: (m: Uint8Array) => string } {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(SPKI_PREFIX_LEN);
    return {
        trust: { kid, publicKeyB64: Buffer.from(raw).toString('base64url'), purpose },
        sign: (m) => Buffer.from(cryptoSign(null, m, privateKey)).toString('base64url'),
    };
}

const observed = (n: number, over: Record<string, unknown> = {}): ChainedEventContent => ({
    tenant_name: CUSTODY_CHAIN_TENANT, instance_id: `obs-${n}`, event_type: 'custody.observed', actor: 'zarel_custody_observer',
    payload: { hash: 'h1', applied_sha: SHA_A, trigger: 'hourly', line_count: 3, sections: SECTIONS, ...over },
});
const compared = (n: number, drifted: unknown[]): ChainedEventContent => ({
    tenant_name: CUSTODY_CHAIN_TENANT, instance_id: `cmp-${n}`, event_type: 'custody.contract_compared', actor: 'zarel_custody_observer',
    payload: { compared: 2, unrecorded: 0, no_version: 0, drifted },
});

/** A chain whose first event sits at `first`, i.e. a SEGMENT of a longer chain. */
function chainOf(contents: ChainedEventContent[], first = 5): VerifierEventRow[] {
    const rows: VerifierEventRow[] = [];
    let prev: Uint8Array = Buffer.from('cc'.repeat(32), 'hex');
    contents.forEach((content, i) => {
        const seq = first + i;
        const eventHash = chainHash({ content, prevHash: prev, seq });
        rows.push({ seq, prevHash: prev, eventHash, content, deletedAt: null });
        prev = eventHash;
    });
    return rows;
}

function sign(key: ReturnType<typeof makeKey>, events: VerifierEventRow[], seq: number, prev: Uint8Array | null, kid = key.trust.kid, tenant: string = CUSTODY_CHAIN_TENANT): VerifierCheckpoint {
    const head = events.find((e) => e.seq === seq)!.eventHash;
    const signable: CheckpointSignable = {
        tenant_name: tenant, log_name: 'custody', seq,
        head_hash_b64: Buffer.from(head).toString('base64url'),
        prev_checkpoint_hash_b64: prev ? Buffer.from(prev).toString('base64url') : null,
        window_id: `2026120801-${seq}`, signed_at: '2026-12-08T01:00:00.000Z', kid,
    };
    const message = buildCheckpointMessage(signable);
    return {
        tenantName: tenant, logName: 'custody', seq, headHash: head,
        prevCheckpointHash: prev, checkpointHash: Buffer.alloc(32), windowId: signable.window_id, kid,
        signatureB64: key.sign(message), signedAt: signable.signed_at,
    };
}

const OWN = 'own-reference';
const clean = (): { events: VerifierEventRow[]; checkpoints: VerifierCheckpoint[]; keys: TrustKey[]; key: ReturnType<typeof makeKey> } => {
    const key = makeKey('custody');
    const events = chainOf([observed(1), compared(1, []), observed(2), compared(2, [])]);
    // A segment: its first checkpoint links to one the bundle does not carry.
    return { events, checkpoints: [sign(key, events, 8, Buffer.alloc(32, 7))], keys: [key.trust], key };
};

describe('verifyCustodyEvidence', () => {
    it('says nothing of a bundle that carries no custody event', () => {
        expect(verifyCustodyEvidence({ events: [], checkpoints: [], keys: [], reference: OWN })).toEqual({ status: 'empty' });
    });

    it('verifies a clean SEGMENT of the chain: its first checkpoint need not be the chain\'s first', () => {
        const { events, checkpoints, keys } = clean();
        const verdict = verifyCustodyEvidence({ events, checkpoints, keys, reference: OWN });
        expect(verdict).toMatchObject({ status: 'verified', observations: 2, comparisons: 2, ownDrift: [], malformed: [] });
        expect(verdict.status === 'verified' && verdict.chain.attestedRange).toEqual({ from: 5, to: 8 });
    });

    it('refuses an event edited after it was signed, at its seq', () => {
        const { events, checkpoints, keys } = clean();
        const edited = events.map((e) => (e.seq === 6 ? { ...e, content: compared(1, [{ reference: 'x', version: null, tables: ['roles'] }]) } : e));
        const verdict = verifyCustodyEvidence({ events: edited, checkpoints, keys, reference: OWN });
        expect(verdict.status).toBe('failed');
        expect(verdict.status === 'failed' && verdict.chain.failures).toContainEqual({ seq: 6, reason: 'event_hash_mismatch' });
    });

    it('refuses a checkpoint signed by a key whose purpose is the tenant checkpoint\'s, and one by a key of no purpose', () => {
        const { events } = clean();
        for (const purpose of ['checkpoint', 'bundle']) {
            const key = makeKey(purpose);
            const verdict = verifyCustodyEvidence({ events, checkpoints: [sign(key, events, 8, Buffer.alloc(32, 7))], keys: [key.trust], reference: OWN });
            expect(verdict.status).toBe('failed');
            expect(verdict.status === 'failed' && verdict.chain.failures).toContainEqual({ seq: 8, reason: 'kid_wrong_purpose' });
        }
    });

    it('refuses a checkpoint signed by a key it was not published under', () => {
        const { events, key } = clean();
        const forger = makeKey('custody');
        const verdict = verifyCustodyEvidence({ events, checkpoints: [sign(forger, events, 8, Buffer.alloc(32, 7), key.trust.kid)], keys: [key.trust], reference: OWN });
        expect(verdict.status === 'failed' && verdict.chain.failures).toContainEqual({ seq: 8, reason: 'checkpoint_signature_invalid' });
    });

    it('refuses a chain that is another tenant\'s, whatever its hashes say', () => {
        const key = makeKey('custody');
        const events = chainOf([observed(1)].map((c) => ({ ...c, tenant_name: 'acme-corp' })));
        const verdict = verifyCustodyEvidence({ events, checkpoints: [sign(key, events, 5, null, key.trust.kid, 'acme-corp')], keys: [key.trust], reference: OWN });
        expect(verdict.status).toBe('failed');
        expect(verdict.status === 'failed' && verdict.chain.failures.map((f) => f.reason)).toContain('tenant_mismatch');
    });

    it('refuses a segment with no checkpoint: consistent, and signed by nothing', () => {
        const { events, keys } = clean();
        const verdict = verifyCustodyEvidence({ events, checkpoints: [], keys, reference: OWN });
        expect(verdict.status).toBe('failed');
        expect(verdict.status === 'failed' && verdict.chain.failures).toContainEqual({ seq: -1, reason: 'no_verified_checkpoint' });
    });

    it('refuses drift the replay finds: a hash that moved with no bootstrap between, named to its section', () => {
        const key = makeKey('custody');
        const events = chainOf([observed(1), observed(2, { hash: 'h2', sections: { ...SECTIONS, acl: 'moved' } })]);
        const verdict = verifyCustodyEvidence({ events, checkpoints: [sign(key, events, 6, null)], keys: [key.trust], reference: OWN });
        expect(verdict.status).toBe('failed');
        expect(verdict.status === 'failed' && verdict.chain.ok).toBe(true);
        expect(verdict.status === 'failed' && verdict.replay).toEqual([{ kind: 'drift', between: ['obs-1', 'obs-2'], sections: ['acl'] }]);
    });

    it('lets a bootstrap move the hash: a declaration changed on purpose is not drift', () => {
        const key = makeKey('custody');
        const events = chainOf([observed(1), observed(2, { hash: 'h2', applied_sha: SHA_B, trigger: 'bootstrap' })]);
        expect(verifyCustodyEvidence({ events, checkpoints: [sign(key, events, 6, null)], keys: [key.trust], reference: OWN }).status).toBe('verified');
    });

    it('refuses an event whose payload does not hold what its type records', () => {
        const key = makeKey('custody');
        const events = chainOf([observed(1, { sections: 'nope' })]);
        const verdict = verifyCustodyEvidence({ events, checkpoints: [sign(key, events, 5, null)], keys: [key.trust], reference: OWN });
        expect(verdict.status === 'failed' && verdict.malformed).toEqual([5]);
    });

    it('reports a comparison that names the bundle\'s own tenant by its reference, and no other tenant\'s', () => {
        const key = makeKey('custody');
        const events = chainOf([
            observed(1),
            compared(1, [{ reference: 'someone-else', version: 'v0', tables: ['entities'] }, { reference: OWN, version: 'v1', tables: ['roles'] }]),
        ]);
        const verdict = verifyCustodyEvidence({ events, checkpoints: [sign(key, events, 6, null)], keys: [key.trust], reference: OWN });
        expect(verdict.status).toBe('verified');
        expect(verdict.status === 'verified' && verdict.ownDrift).toEqual([{ seq: 6, drift: { reference: OWN, version: 'v1', tables: ['roles'] } }]);
    });

    it('reads no drift for a bundle that carries no reference of its own', () => {
        const key = makeKey('custody');
        const events = chainOf([observed(1), compared(1, [{ reference: OWN, version: 'v1', tables: ['roles'] }])]);
        const verdict = verifyCustodyEvidence({ events, checkpoints: [sign(key, events, 6, null)], keys: [key.trust], reference: null });
        expect(verdict.status === 'verified' && verdict.ownDrift).toBeNull();
    });

    it('keeps the whole-chain link strict: only a segment may start at a checkpoint that links to one not carried', () => {
        const { events, checkpoints, keys } = clean();
        const strict = verifyChain({ events, checkpoints, keys, expected: { tenantName: CUSTODY_CHAIN_TENANT, logName: 'custody' }, keyPurpose: 'custody' });
        expect(strict.failures).toContainEqual({ seq: 8, reason: 'checkpoint_chain_broken' });
        expect(verifyChain({ events, checkpoints, keys, expected: { tenantName: CUSTODY_CHAIN_TENANT, logName: 'custody' }, keyPurpose: 'custody', segment: true }).ok).toBe(true);
    });
});
