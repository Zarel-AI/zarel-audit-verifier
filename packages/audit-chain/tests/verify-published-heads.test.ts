// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Nicolas Moreno
/**
 * A segment that diverges from a published head fails.
 *
 * The case that matters is the REWRITE: a chain re-hashed consistently after an edit verifies on
 * its own (`verifyChain` with checkpoints re-signed over it would pass), and only a head published
 * before the edit can refuse it. Each other reason is exercised once, and a head that cannot be
 * compared is never counted as a match.
 */

import { generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import {
    verifyPublishedHeads,
    chainHash,
    checkpointHash,
    buildCheckpointMessage,
    CHECKPOINT_SCHEMA_VERSION_SEAL,
    GENESIS,
    type ChainedEventContent,
    type VerifierEventRow,
    type VerifierCheckpoint,
    type TrustKey,
    type CheckpointSignable,
    type TerminalDescriptor,
} from '../src/index.js';

const SPKI_PREFIX_LEN = 12;
const TENANT = 'demo-tenant';
const LOG = 'state_machine';

function makeKey(purpose = 'checkpoint', kid = 'k_test'): { trust: TrustKey; sign: (m: Uint8Array) => string } {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(SPKI_PREFIX_LEN);
    return {
        trust: { kid, publicKeyB64: Buffer.from(raw).toString('base64url'), purpose },
        sign: (m) => Buffer.from(cryptoSign(null, m, privateKey)).toString('base64url'),
    };
}

function content(seq: number, to = `s${seq}`): ChainedEventContent {
    return { tenant_name: TENANT, instance_id: '11111111-1111-1111-1111-111111111111', field_name: 'status', from_state: `s${seq - 1}`, to_state: to, actor: 'alice' };
}

/** A valid chain of `n` events; `edit` rewrites one event's content and re-hashes everything after it. */
function buildChain(n: number, edit?: { seq: number; to: string }): VerifierEventRow[] {
    const rows: VerifierEventRow[] = [];
    let prev = GENESIS;
    for (let seq = 1; seq <= n; seq++) {
        const c = edit?.seq === seq ? content(seq, edit.to) : content(seq);
        const eventHash = chainHash({ content: c, prevHash: prev, seq });
        rows.push({ seq, prevHash: prev, eventHash, content: c, deletedAt: null });
        prev = eventHash;
    }
    return rows;
}

function sign(
    key: ReturnType<typeof makeKey>,
    head: { seq: number; hash: Uint8Array },
    prev: VerifierCheckpoint | null,
    opts: { tenant?: string; terminal?: TerminalDescriptor; hour?: number } = {},
): VerifierCheckpoint {
    const prevHash = prev ? checkpointHash(toSignable(prev)) : null;
    const signable: CheckpointSignable = {
        tenant_name: opts.tenant ?? TENANT,
        log_name: LOG,
        seq: head.seq,
        head_hash_b64: Buffer.from(head.hash).toString('base64url'),
        prev_checkpoint_hash_b64: prevHash ? Buffer.from(prevHash).toString('base64url') : null,
        window_id: opts.terminal ? `seal:${LOG}` : `20261007${String(opts.hour ?? head.seq).padStart(2, '0')}`,
        signed_at: `2026-10-07T${String(opts.hour ?? head.seq).padStart(2, '0')}:00:00.000Z`,
        kid: key.trust.kid,
        ...(opts.terminal ? { schema_version: CHECKPOINT_SCHEMA_VERSION_SEAL, terminal: opts.terminal } : {}),
    };
    return {
        tenantName: signable.tenant_name,
        logName: signable.log_name,
        seq: signable.seq,
        headHash: head.hash,
        prevCheckpointHash: prevHash,
        checkpointHash: checkpointHash(signable),
        windowId: signable.window_id,
        kid: signable.kid,
        signatureB64: key.sign(buildCheckpointMessage(signable)),
        signedAt: signable.signed_at,
        ...(opts.terminal ? { schemaVersion: CHECKPOINT_SCHEMA_VERSION_SEAL, terminal: opts.terminal } : {}),
    };
}

function toSignable(cp: VerifierCheckpoint): CheckpointSignable {
    return {
        tenant_name: cp.tenantName, log_name: cp.logName, seq: cp.seq,
        head_hash_b64: Buffer.from(cp.headHash).toString('base64url'),
        prev_checkpoint_hash_b64: cp.prevCheckpointHash ? Buffer.from(cp.prevCheckpointHash).toString('base64url') : null,
        window_id: cp.windowId, signed_at: cp.signedAt, kid: cp.kid,
        ...(cp.schemaVersion !== undefined ? { schema_version: cp.schemaVersion } : {}),
        ...(cp.terminal !== undefined ? { terminal: cp.terminal } : {}),
    };
}

const headOf = (chain: VerifierEventRow[], seq: number): { seq: number; hash: Uint8Array } =>
    ({ seq, hash: chain.find((e) => e.seq === seq)!.eventHash });

function verify(events: VerifierEventRow[], published: VerifierCheckpoint[], keys: TrustKey[]): ReturnType<typeof verifyPublishedHeads> {
    return verifyPublishedHeads({ tenantName: TENANT, logName: LOG, events, published, keys });
}

describe('verifyPublishedHeads', () => {
    const key = makeKey();
    const original = buildChain(10);
    const c3 = sign(key, headOf(original, 3), null);
    const c6 = sign(key, headOf(original, 6), c3);
    const c9 = sign(key, headOf(original, 9), c6);

    it('a segment that is the published chain matches every head inside it', () => {
        const v = verify(original, [c3, c6, c9], [key.trust]);
        expect(v).toEqual({ ok: true, headsMatched: 3, headsNotCovered: 0, failures: [] });
    });

    it('REWRITE: a chain re-hashed after an edit fails at the first published head past the edit', () => {
        const rewritten = buildChain(10, { seq: 2, to: 'approved' });
        const v = verify(rewritten, [c3, c6, c9], [key.trust]);
        expect(v.ok).toBe(false);
        expect(v.failures).toEqual([
            { seq: 3, reason: 'published_head_mismatch' },
            { seq: 6, reason: 'published_head_mismatch' },
            { seq: 9, reason: 'published_head_mismatch' },
        ]);
    });

    it('a head past the segment is NOT COVERED, never a match', () => {
        const v = verify(original.slice(0, 5), [c3, c6], [key.trust]);
        expect(v).toEqual({ ok: true, headsMatched: 1, headsNotCovered: 1, failures: [] });
    });

    it('no published head inside the segment proved nothing, and fails', () => {
        const v = verify(original.slice(0, 2), [c3], [key.trust]);
        expect(v.ok).toBe(false);
        expect(v.headsNotCovered).toBe(1);
        expect(v.failures).toEqual([{ seq: -1, reason: 'no_covered_published_head' }]);
    });

    it('a head dropped from the middle of the published run breaks the link', () => {
        const v = verify(original, [c3, c9], [key.trust]);
        expect(v.failures).toContainEqual({ seq: 9, reason: 'checkpoint_chain_broken' });
    });

    it('a head signed by a bundle-purpose key is refused and not compared', () => {
        const bundle = makeKey('bundle', 'k_bundle');
        const forged = sign(bundle, headOf(buildChain(10, { seq: 2, to: 'approved' }), 3), null);
        const v = verify(original, [forged], [key.trust, bundle.trust]);
        expect(v.failures).toEqual([
            { seq: 3, reason: 'kid_wrong_purpose' },
            { seq: -1, reason: 'no_covered_published_head' },
        ]);
    });

    it('an altered head hash fails its signature and is not compared', () => {
        const tampered = { ...c3, headHash: headOf(buildChain(10, { seq: 2, to: 'approved' }), 3).hash };
        const v = verify(original, [tampered], [key.trust]);
        expect(v.failures).toEqual([
            { seq: 3, reason: 'checkpoint_signature_invalid' },
            { seq: -1, reason: 'no_covered_published_head' },
        ]);
    });

    it('a head of another tenant is refused', () => {
        const foreign = sign(key, headOf(original, 3), null, { tenant: 'other-tenant' });
        expect(verify(original, [foreign, c6], [key.trust]).failures).toContainEqual({ seq: 3, reason: 'published_head_foreign' });
    });

    it('an event past a published terminal checkpoint fails: the chain was sealed there', () => {
        const sealed = sign(key, headOf(original, 6), c3, { terminal: { kind: 'sealed' }, hour: 12 });
        const v = verify(original, [c3, sealed], [key.trust]);
        expect(v.failures).toEqual([{ seq: 6, reason: 'event_after_published_terminal' }]);
        expect(verify(original.slice(0, 6), [c3, sealed], [key.trust]).ok).toBe(true);
    });

    it('an empty-chain terminal is GENESIS at seq 0', () => {
        const empty = sign(key, { seq: 0, hash: GENESIS }, null, { terminal: { kind: 'empty_chain' } });
        expect(verify([], [empty], [key.trust])).toEqual({ ok: true, headsMatched: 1, headsNotCovered: 0, failures: [] });
    });

    it('a segment whose earlier events were rewritten fails, even when the event at the published seq was kept', () => {
        // Events 1..3 rewritten and re-hashed; event 4 copied byte for byte, its stored prev_hash
        // included. Its own hash still equals the published head — only the link from 3 to 4 tells.
        const rewritten = buildChain(10, { seq: 2, to: 'approved' });
        const spliced = [...rewritten.slice(0, 3), ...original.slice(3)];
        const c4 = sign(key, headOf(original, 4), null);
        const v = verify(spliced, [c4], [key.trust]);
        expect(v.ok).toBe(false);
        expect(v.failures).toContainEqual({ seq: 4, reason: 'segment_link_broken' });
    });

    it('one head whose kid is missing is that head\'s failure only, not a broken link after it', () => {
        const other = makeKey('checkpoint', 'k_retired');
        const mid = sign(other, headOf(original, 6), c3);
        const after = sign(key, headOf(original, 9), mid);
        const v = verify(original, [c3, mid, after], [key.trust]);
        expect(v.failures).toEqual([{ seq: 6, reason: 'unknown_kid' }]);
    });
});
