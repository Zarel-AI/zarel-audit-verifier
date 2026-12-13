// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Nicolas Moreno
/**
 * Check a chain segment against heads a deployment PUBLISHED, possibly long before the segment
 * was exported.
 *
 * `verifyChain` trusts the checkpoints that travel with the segment. A deployment that rewrote a
 * chain and re-signed it would hand over a segment whose own checkpoints agree with it. A head
 * published earlier — and kept by someone else — is what that rewrite cannot reach: the recomputed
 * head at a published `seq` must equal the published head hash, or the segment is not the chain
 * that was attested then.
 *
 * Each published checkpoint is verified on its own terms first (published kid, `checkpoint`
 * purpose, inside its validity window, signature over its signed fields, and the link to the
 * published checkpoint before it). Only a checkpoint that verifies is compared to the segment; one
 * outside the segment's range is reported as NOT COVERED, never as verified. A verification in
 * which no published head falls inside the segment proved nothing, and fails.
 */

import { GENESIS, chainHash, checkpointHash } from './chain-hash.js';
import {
    checkpointKeyFailure,
    type CheckpointKeyFailure,
    checkpointSignatureVerifies,
    indexTrustKeys,
    toSignable,
    type TrustKey,
    type VerifierCheckpoint,
    type VerifierEventRow,
    type VerifyFailureReason,
} from './verify-chain.js';

export type PublishedHeadFailureReason =
    | CheckpointKeyFailure
    | Extract<VerifyFailureReason, 'checkpoint_signature_invalid' | 'checkpoint_chain_broken'>
    /** The segment does not link: an event's prev_hash is not the recomputed head before it. */
    | 'segment_link_broken'
    /** A published head names a different tenant or log than the segment. */
    | 'published_head_foreign'
    /** The recomputed head at a published `seq` differs from the published head hash. */
    | 'published_head_mismatch'
    /** The segment carries an event past a published TERMINAL checkpoint: the chain was sealed there. */
    | 'event_after_published_terminal'
    /** No verified published head falls inside the segment. */
    | 'no_covered_published_head';

export interface PublishedHeadsVerdict {
    readonly ok: boolean;
    /** Published checkpoints that verified AND fall inside the segment, and matched it. */
    readonly headsMatched: number;
    /** Published checkpoints that verified and fall outside the segment: neither confirm nor refute it. */
    readonly headsNotCovered: number;
    readonly failures: ReadonlyArray<{ seq: number; reason: PublishedHeadFailureReason }>;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
}

export function verifyPublishedHeads(input: {
    tenantName: string;
    logName: string;
    events: ReadonlyArray<VerifierEventRow>;
    published: ReadonlyArray<VerifierCheckpoint>;
    keys: ReadonlyArray<TrustKey>;
}): PublishedHeadsVerdict {
    const failures: { seq: number; reason: PublishedHeadFailureReason }[] = [];
    const keyByKid = indexTrustKeys(input.keys);

    // The recomputed head after each event of the segment — never the stored event_hash — and
    // only while the segment links: each event's prev_hash must be the head recomputed before it.
    // An event's own hash covers its stored prev_hash, so without this a segment whose earlier
    // events were rewritten would still match a head published over an event it kept verbatim.
    // Past a break (or a gap) no head is known, so a published head there is not covered.
    const events = [...input.events].sort((a, b) => a.seq - b.seq);
    const headBySeq = new Map<number, Uint8Array>();
    let prior: { seq: number; head: Uint8Array } | null = null;
    for (const ev of events) {
        if (prior !== null && (ev.seq !== prior.seq + 1 || !bytesEqual(ev.prevHash, prior.head))) {
            failures.push({ seq: ev.seq, reason: 'segment_link_broken' });
            break;
        }
        const head = chainHash({ content: ev.content, prevHash: ev.prevHash, seq: ev.seq });
        headBySeq.set(ev.seq, head);
        prior = { seq: ev.seq, head };
    }
    const lastSeq = events.length > 0 ? events[events.length - 1].seq : null;

    // The published order is the write-side link order: (seq, signed_at).
    const published = [...input.published].sort((a, b) => a.seq - b.seq || a.signedAt.localeCompare(b.signedAt));
    let headsMatched = 0;
    let headsNotCovered = 0;
    // A page of published heads may start anywhere in the history, so the first one's link is
    // not checked; every later one must link to the RECOMPUTED hash of the one before it.
    let prevHash: Uint8Array | null = null;
    for (const cp of published) {
        if (cp.tenantName !== input.tenantName || cp.logName !== input.logName) {
            failures.push({ seq: cp.seq, reason: 'published_head_foreign' });
            continue;
        }
        const keyReason = checkpointKeyFailure(cp, keyByKid);
        if (keyReason !== null) {
            // Its own failure, and still a link of the run: the next head links to it.
            failures.push({ seq: cp.seq, reason: keyReason });
            prevHash = checkpointHash(toSignable(cp));
            continue;
        }
        // As in `verifyChain`: a bad signature is reported and the link is still checked and
        // carried forward, but an unverified head is never compared to the segment.
        const signatureOk = checkpointSignatureVerifies(cp, keyByKid);
        if (!signatureOk) {
            failures.push({ seq: cp.seq, reason: 'checkpoint_signature_invalid' });
        }
        if (prevHash !== null && (cp.prevCheckpointHash === null || !bytesEqual(prevHash, cp.prevCheckpointHash))) {
            failures.push({ seq: cp.seq, reason: 'checkpoint_chain_broken' });
        }
        prevHash = checkpointHash(toSignable(cp));
        if (!signatureOk) {
            continue;
        }

        if (cp.terminal !== undefined && lastSeq !== null && lastSeq > cp.seq) {
            failures.push({ seq: cp.seq, reason: 'event_after_published_terminal' });
        }
        const recomputed = cp.terminal?.kind === 'empty_chain' && cp.seq === 0 ? GENESIS : headBySeq.get(cp.seq);
        if (recomputed === undefined) {
            headsNotCovered += 1;
        } else if (!bytesEqual(recomputed, cp.headHash)) {
            failures.push({ seq: cp.seq, reason: 'published_head_mismatch' });
        } else {
            headsMatched += 1;
        }
    }
    if (headsMatched === 0 && !failures.some((f) => f.reason === 'published_head_mismatch')) {
        failures.push({ seq: -1, reason: 'no_covered_published_head' });
    }
    return { ok: failures.length === 0, headsMatched, headsNotCovered, failures };
}
