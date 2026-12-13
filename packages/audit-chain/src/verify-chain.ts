// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Nicolas Moreno
/**
 * The offline chain verifier. PURE — no network, no database. The
 * single source of chain-verification truth: the `zarel verify` CLI and any
 * evidence-bundle verifier wrap this one function. Ed25519 is verified with `node:crypto`
 * (no libsodium dependency here); a golden interop test proves parity with the
 * libsodium signer.
 */

import { createPublicKey, verify as cryptoVerify, type KeyObject } from 'node:crypto';
import { type ChainedEventContent } from './event-encode.js';
import { GENESIS, chainHash, buildCheckpointMessage, checkpointHash, type CheckpointSignable, type TerminalDescriptor } from './chain-hash.js';

export interface TrustKey {
    readonly kid: string;
    readonly publicKeyB64: string; // base64url (URLSAFE_NO_PADDING) raw 32-byte Ed25519 key
    // Optional validity window (ISO-8601). Absent ⇒ no bound on that edge, which
    // keeps windowless trust keys verifying exactly as they always have.
    // The cutoff is sound ONLY for honest rotation/decommission — `signed_at` is
    // operator-controlled, so it orders honest retirements but does NOT defend
    // against a compromised key (which can backdate `signed_at`); that needs an
    // external time anchor (an RFC 3161 TSA timestamp).
    readonly validFrom?: string | null; // inclusive lower bound: signed_at >= validFrom
    readonly validUntil?: string | null; // exclusive upper bound: signed_at < validUntil
    readonly revokedAt?: string | null; // exclusive cutoff: signed_at < revokedAt
    // What the key may attest. A checkpoint verifies ONLY against a key whose purpose is
    // `checkpoint`; a key of any other purpose — or of none — is refused with
    // `kid_wrong_purpose`. The deployment signs bundle manifests with a SEPARATE key held by
    // a process that can also write the chains, so a key that is not declared a checkpoint key
    // must never be able to attest one.
    readonly purpose?: string | null;
}

/** The purpose a trust key must declare to attest a checkpoint. */
export const CHECKPOINT_KEY_PURPOSE = 'checkpoint';

export interface VerifierEventRow {
    readonly seq: number;
    readonly prevHash: Uint8Array;
    readonly eventHash: Uint8Array;
    readonly content: ChainedEventContent;
    readonly deletedAt: string | null;
}

export interface VerifierCheckpoint {
    readonly tenantName: string;
    readonly logName: string;
    readonly seq: number;
    readonly headHash: Uint8Array;
    readonly prevCheckpointHash: Uint8Array | null;
    readonly checkpointHash: Uint8Array;
    readonly windowId: string;
    readonly kid: string;
    readonly signatureB64: string;
    readonly signedAt: string;
    // Terminal seal: the V2 signed fields. Absent ⇒ V1 checkpoint
    // (verified exactly as before — dual-version dispatch). Present ⇒ the
    // signature covers them, so a verified terminal descriptor is authentic.
    readonly schemaVersion?: number;
    readonly terminal?: TerminalDescriptor;
}

export type VerifyFailureReason =
    | 'event_hash_mismatch'
    | 'prev_hash_mismatch'
    | 'seq_gap'
    | 'seq_duplicate'
    | 'soft_deleted_event'
    | 'checkpoint_chain_broken'
    | 'checkpoint_signature_invalid'
    | 'checkpoint_anchor_mismatch'
    | 'no_verified_checkpoint'
    | 'tenant_mismatch'
    | 'log_mismatch'
    | 'unknown_kid'
    | 'kid_not_yet_valid'
    | 'kid_expired'
    | 'kid_revoked'
    | 'kid_wrong_purpose';

/** Why a checkpoint's key cannot attest it — the subset `checkpointKeyFailure` answers. */
export type CheckpointKeyFailure = Extract<VerifyFailureReason,
    'unknown_kid' | 'kid_wrong_purpose' | 'kid_not_yet_valid' | 'kid_expired' | 'kid_revoked'>;

/** An inclusive range of chain positions. */
export interface SeqRange {
    readonly from: number;
    readonly to: number;
}

export interface Verdict {
    readonly ok: boolean;
    /**
     * The events a signature attests: from the first event supplied to the highest checkpoint whose
     * signature AND anchor verified. Null when no such checkpoint anchors an event.
     */
    readonly attestedRange: SeqRange | null;
    /**
     * The events after {@link attestedRange} (all of them when it is null): hash-consistent with
     * the rest, and attested by no signature. A truncated or rewritten tail is undetectable here,
     * so it is never reported as attested.
     */
    readonly unattestedTail: SeqRange | null;
    readonly checkpointsVerified: number;
    readonly keyKid: string | null;
    readonly failures: ReadonlyArray<{ seq: number; reason: VerifyFailureReason }>;
    /**
     * The terminal descriptor of a SIGNATURE-VERIFIED terminal
     * checkpoint in this chain, or null. Because it is signature-covered, a
     * non-null value is an authentic offline proof that the chain was terminally
     * sealed (or was empty). Only set when the terminal checkpoint's signature +
     * anchor verified — never trusted from an unverified checkpoint.
     */
    readonly terminal: TerminalDescriptor | null;
}

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) {
        return false;
    }
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
        diff |= a[i] ^ b[i];
    }
    return diff === 0;
}

/**
 * Enforce a trust key's validity window against a checkpoint's `signed_at`.
 * Returns the specific failure reason, or null when the timestamp is inside the
 * window (or no window is declared). Bounds are compared as instants (epoch ms),
 * not lexicographically, so manifests with varied ISO precision/offset still
 * compare correctly.
 *
 * Fail-closed: if a key declares ANY window/revocation bound but `signed_at` is
 * unparseable, the checkpoint is rejected (we cannot place it inside the window)
 * — a windowed key with no usable timestamp is never given the benefit of the
 * doubt. `signed_at` is the artifact-under-test's field,
 * so failing closed here is the security-relevant edge. A window-less key is
 * unaffected (no bound → null) and verifies exactly as before. An unparseable
 * *bound* is skipped per-edge: the trust-keys are the operator-supplied trust
 * anchor (like a CA bundle), not the artifact under test, so a malformed bound is
 * operator misconfiguration (to be caught when the trust keys are published),
 * not an attack surface; the other edges still apply.
 */
function keyWindowFailure(key: TrustKey, signedAt: string): CheckpointKeyFailure | null {
    const hasBound = key.validFrom != null || key.validUntil != null || key.revokedAt != null;
    const at = Date.parse(signedAt);
    if (Number.isNaN(at)) {
        if (!hasBound) {
            return null;
        }
        // Most-severe-first: we cannot prove the checkpoint predates retirement.
        if (key.revokedAt != null) {
            return 'kid_revoked';
        }
        if (key.validUntil != null) {
            return 'kid_expired';
        }
        return 'kid_not_yet_valid';
    }
    if (key.validFrom != null) {
        const from = Date.parse(key.validFrom);
        if (!Number.isNaN(from) && at < from) {
            return 'kid_not_yet_valid';
        }
    }
    if (key.validUntil != null) {
        const until = Date.parse(key.validUntil);
        if (!Number.isNaN(until) && at >= until) {
            return 'kid_expired';
        }
    }
    if (key.revokedAt != null) {
        const revoked = Date.parse(key.revokedAt);
        if (!Number.isNaN(revoked) && at >= revoked) {
            return 'kid_revoked';
        }
    }
    return null;
}

function publicKeyFromRaw(raw: Buffer): KeyObject {
    return createPublicKey({
        key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
        format: 'der',
        type: 'spki',
    });
}

/**
 * Verify an Ed25519 signature (base64url) over `message` with a RAW 32-byte
 * public key. The SINGLE Ed25519 checkpoint-verification primitive (SPKI-wrap +
 * `verify(null, …)` — `null` is required for Ed25519). Fails closed to `false` on
 * any malformed key/signature. Exported so a caller that checks a single
 * checkpoint signature reuses it rather than re-deriving the SPKI prefix + crypto
 * call (one place to change the key encoding). `verifyChain` uses it internally too.
 */
export function verifyEd25519Raw(message: Uint8Array, publicKeyRaw: Uint8Array, signatureB64: string): boolean {
    try {
        return cryptoVerify(
            null,
            Buffer.from(message),
            publicKeyFromRaw(Buffer.from(publicKeyRaw)),
            Buffer.from(signatureB64, 'base64url'),
        );
    } catch {
        return false;
    }
}

export function toSignable(cp: VerifierCheckpoint): CheckpointSignable {
    // Reproduce the EXACT signed message. V1 checkpoints (no schemaVersion) omit
    // schema_version + terminal so `canonicalJson` drops them → the shipped bytes.
    // V2 (terminal) checkpoints re-include them so the signature reproduces and
    // the terminal descriptor is signature-covered.
    return {
        tenant_name: cp.tenantName,
        log_name: cp.logName,
        seq: cp.seq,
        head_hash_b64: Buffer.from(cp.headHash).toString('base64url'),
        prev_checkpoint_hash_b64: cp.prevCheckpointHash
            ? Buffer.from(cp.prevCheckpointHash).toString('base64url')
            : null,
        window_id: cp.windowId,
        signed_at: cp.signedAt,
        kid: cp.kid,
        ...(cp.schemaVersion !== undefined ? { schema_version: cp.schemaVersion } : {}),
        ...(cp.terminal !== undefined ? { terminal: cp.terminal } : {}),
    };
}

/**
 * The trust keys by `kid`. A kid published twice resolves to its entry with a DIFFERENT purpose if
 * there is one, so one key listed under both purposes cannot attest a checkpoint by being read
 * first.
 */
export function indexTrustKeys(keys: ReadonlyArray<TrustKey>, purpose: string = CHECKPOINT_KEY_PURPOSE): ReadonlyMap<string, TrustKey> {
    const keyByKid = new Map<string, TrustKey>();
    for (const k of keys) {
        const seen = keyByKid.get(k.kid);
        if (seen === undefined || seen.purpose === purpose) {
            keyByKid.set(k.kid, k);
        }
    }
    return keyByKid;
}

/**
 * Why `cp`'s key cannot attest it, or null when it can: the kid is published, it is a checkpoint
 * key, and `cp` was signed inside its window. Purpose before window and signature: a key that is
 * not a checkpoint key cannot attest a checkpoint however valid its signature is — the bundle key
 * is held by a process that can also write the chain it would be attesting. One clear reason per
 * checkpoint; the caller skips the signature and link checks on a non-null answer.
 */
export function checkpointKeyFailure(cp: VerifierCheckpoint, keyByKid: ReadonlyMap<string, TrustKey>, purpose: string = CHECKPOINT_KEY_PURPOSE): CheckpointKeyFailure | null {
    const key = keyByKid.get(cp.kid);
    if (!key) {
        return 'unknown_kid';
    }
    if (key.purpose !== purpose) {
        return 'kid_wrong_purpose';
    }
    return keyWindowFailure(key, cp.signedAt);
}

/** `cp`'s Ed25519 signature over its signed fields, under its kid. Ask `checkpointKeyFailure` first. */
export function checkpointSignatureVerifies(cp: VerifierCheckpoint, keyByKid: ReadonlyMap<string, TrustKey>): boolean {
    const key = keyByKid.get(cp.kid);
    return key !== undefined && verifyEd25519Raw(
        buildCheckpointMessage(toSignable(cp)),
        Buffer.from(key.publicKeyB64, 'base64url'),
        cp.signatureB64,
    );
}

/**
 * Recompute the chain over the supplied segment + checkpoints and validate it
 * against the trust keys. Reports each anomaly at the exact `seq`. Events after
 * the last anchored checkpoint are hash-consistent but unattested: not a failure,
 * and reported apart (`unattestedTail`), never inside `attestedRange`.
 */
export function verifyChain(input: {
    events: ReadonlyArray<VerifierEventRow>;
    checkpoints: ReadonlyArray<VerifierCheckpoint>;
    keys: ReadonlyArray<TrustKey>;
    /**
     * Whose chain this must be, when the caller knows: a bundle's signed manifest names its tenant
     * and its log. Every checkpoint and every event is then held to it, so a chain that is
     * internally consistent but belongs to another tenant or another log does not verify. Absent,
     * the first checkpoint's tenant is the one every other must share.
     */
    expected?: { readonly tenantName: string; readonly logName: string };
    /**
     * The purpose a key must declare to attest these checkpoints; `checkpoint` when absent. The deployment's
     * `custody` chain is signed by a seat of its own, with a key of its own purpose (ADR-0154 D3): a tenant
     * signer's key then attests none of it, and the custody key attests none of a tenant's.
     */
    keyPurpose?: string;
    /**
     * The events and checkpoints are one SEGMENT of a longer chain, not its start (the custody chain's slice
     * a tenant's bundle carries, ADR-0154): the first checkpoint supplied is not required to be the chain's
     * first. Every other link, and every anchor, is checked as for a whole chain.
     */
    segment?: boolean;
}): Verdict {
    const failures: { seq: number; reason: VerifyFailureReason }[] = [];
    const keyPurpose = input.keyPurpose ?? CHECKPOINT_KEY_PURPOSE;
    const keyByKid = indexTrustKeys(input.keys, keyPurpose);

    // 1. Sort events by seq (verifier is order-tolerant on input). Checkpoints
    // sort by (seq, signed_at): a heartbeat checkpoint (one signed for a window in
    // which no new event was appended) shares its predecessor's seq, so
    // signed_at is the chain-link tiebreaker — without it same-seq checkpoints
    // could be checked out of link order and spuriously fail.
    const events = [...input.events].sort((a, b) => a.seq - b.seq);
    const checkpoints = [...input.checkpoints].sort(
        (a, b) => a.seq - b.seq || a.signedAt.localeCompare(b.signedAt),
    );

    let keyKid: string | null = null;
    let checkpointsVerified = 0;
    // Checkpoints whose Ed25519 signature verified — the terminal descriptor is
    // trusted (offline-provable) ONLY for one of these (it is signature-covered).
    const sigVerified = new Set<VerifierCheckpoint>();
    // Checkpoints the verdict rejects for what they claim, though their signature verified: a broken
    // link, or another tenant's or log's. None of them attests anything.
    const rejected = new Set<VerifierCheckpoint>();

    // 2. Verify each checkpoint signature + 3. the checkpoint-chain links.
    let prevCheckpointHash: Uint8Array | null = null;
    let firstCheckpoint = true;
    for (const cp of checkpoints) {
        keyKid = cp.kid;
        const keyReason = checkpointKeyFailure(cp, keyByKid, keyPurpose);
        if (keyReason !== null) {
            failures.push({ seq: cp.seq, reason: keyReason });
            continue;
        }
        if (!checkpointSignatureVerifies(cp, keyByKid)) {
            failures.push({ seq: cp.seq, reason: 'checkpoint_signature_invalid' });
        } else {
            checkpointsVerified += 1;
            sigVerified.add(cp);
        }

        // checkpoint-chain link: each prev_checkpoint_hash must equal the prior checkpoint's hash.
        const expectedPrev = firstCheckpoint ? null : prevCheckpointHash;
        const linkOk =
            (firstCheckpoint && input.segment === true) ||
            (expectedPrev === null && cp.prevCheckpointHash === null) ||
            (expectedPrev !== null &&
                cp.prevCheckpointHash !== null &&
                bytesEqual(expectedPrev, cp.prevCheckpointHash));
        if (!linkOk) {
            failures.push({ seq: cp.seq, reason: 'checkpoint_chain_broken' });
            rejected.add(cp);
        }
        // Link forward on the RECOMPUTED hash of the signed fields — never the
        // caller-supplied `cp.checkpointHash`, which is not a signed field and so
        // is forgeable. Trusting it would let an attacker drop a genuine
        // intermediate checkpoint and overwrite this field to bridge the gap.
        prevCheckpointHash = checkpointHash(toSignable(cp));
        firstCheckpoint = false;
    }

    // 4. Recompute the event chain.
    let expectedSeq = events.length > 0 ? events[0].seq : 0;
    let priorHash: Uint8Array | null = null;
    const headBySeq = new Map<number, Uint8Array>();
    for (const ev of events) {
        if (ev.seq < expectedSeq) {
            failures.push({ seq: ev.seq, reason: 'seq_duplicate' });
        } else if (ev.seq > expectedSeq) {
            failures.push({ seq: ev.seq, reason: 'seq_gap' });
        }
        expectedSeq = ev.seq + 1;

        const recomputed = chainHash({ content: ev.content, prevHash: ev.prevHash, seq: ev.seq });
        if (!bytesEqual(recomputed, ev.eventHash)) {
            failures.push({ seq: ev.seq, reason: 'event_hash_mismatch' });
        }
        if (priorHash !== null && !bytesEqual(priorHash, ev.prevHash)) {
            failures.push({ seq: ev.seq, reason: 'prev_hash_mismatch' });
        }
        if (ev.deletedAt !== null) {
            failures.push({ seq: ev.seq, reason: 'soft_deleted_event' });
        }
        // The recorded event_hash is the head AFTER this event — recompute, do not trust the stored one.
        headBySeq.set(ev.seq, recomputed);
        priorHash = recomputed;
    }

    // 5. Anchor each checkpoint to the recomputed head at its seq. A checkpoint
    // whose seq is not reconstructable from the supplied events (missing/
    // truncated events) is an anchor failure — the bundle does not actually
    // verify what the checkpoint attests; we must not pass it silently.
    //
    // Empty-chain terminal: a signed `empty_chain` terminal attests
    // seq 0 / GENESIS with NO events, so there is no recomputed head to anchor to
    // — its anchor IS GENESIS at seq 0. Because `terminal.kind` is signature-
    // covered, only a genuinely-signed empty-chain seal can take this branch.
    const anchorVerified = new Set<VerifierCheckpoint>();
    for (const cp of checkpoints) {
        if (cp.terminal?.kind === 'empty_chain') {
            if (cp.seq === 0 && bytesEqual(cp.headHash, GENESIS)) {
                anchorVerified.add(cp);
            } else {
                failures.push({ seq: cp.seq, reason: 'checkpoint_anchor_mismatch' });
            }
            continue;
        }
        const recomputedHead = headBySeq.get(cp.seq);
        if (!recomputedHead || !bytesEqual(recomputedHead, cp.headHash)) {
            failures.push({ seq: cp.seq, reason: 'checkpoint_anchor_mismatch' });
        } else {
            anchorVerified.add(cp);
        }
    }

    // The offline-provable terminal descriptor: a checkpoint whose signature AND
    // anchor verified and that carries a terminal marker. Prefer 'sealed' over a
    // co-present empty-chain (a sealed data-chain is the stronger statement).
    let terminal: TerminalDescriptor | null = null;
    for (const cp of checkpoints) {
        if (cp.terminal && sigVerified.has(cp) && anchorVerified.has(cp)) {
            terminal = cp.terminal;
            if (cp.terminal.kind === 'sealed') break;
        }
    }

    // 6. One tenant and one log. A checkpoint signs both, so the expected ones — or else the first
    // checkpoint's tenant — name whose chain this is; an event or a checkpoint naming another is
    // not part of it, whatever its hashes say.
    const tenant = input.expected?.tenantName ?? checkpoints[0]?.tenantName;
    if (input.expected !== undefined) {
        for (const cp of checkpoints) {
            if (cp.logName !== input.expected.logName) {
                failures.push({ seq: cp.seq, reason: 'log_mismatch' });
                rejected.add(cp);
            }
        }
    }
    if (tenant !== undefined) {
        for (const cp of checkpoints) {
            if (cp.tenantName !== tenant) {
                failures.push({ seq: cp.seq, reason: 'tenant_mismatch' });
                rejected.add(cp);
            }
        }
        for (const ev of events) {
            if (ev.content.tenant_name !== tenant) failures.push({ seq: ev.seq, reason: 'tenant_mismatch' });
        }
    }

    // 7. Attestation gate: the Ed25519 checkpoint signatures are the ONLY
    // cryptographic anchor. With zero verified checkpoints the verifier has proven
    // self-consistency, not authenticity — a forged fresh chain (every eventHash
    // recomputed) or an empty input would otherwise pass. `ok` requires at least
    // one signature-verified checkpoint (seq -1 marks this chain-level failure).
    if (checkpointsVerified === 0) {
        failures.push({ seq: -1, reason: 'no_verified_checkpoint' });
    }

    // 8. What a signature attests, and the tail none does. Only a checkpoint whose signature AND
    // anchor verified attests the events up to its seq, unless the verdict rejects it for what it
    // claims; an empty-chain seal anchors no event.
    let attestedTo: number | null = null;
    for (const cp of checkpoints) {
        if (sigVerified.has(cp) && anchorVerified.has(cp) && !rejected.has(cp) && headBySeq.has(cp.seq)) {
            attestedTo = attestedTo === null ? cp.seq : Math.max(attestedTo, cp.seq);
        }
    }
    const first = events[0]?.seq;
    const last = events[events.length - 1]?.seq;
    const attestedRange = first !== undefined && attestedTo !== null ? { from: first, to: attestedTo } : null;
    const unattestedFrom = attestedTo === null ? first : attestedTo + 1;
    const unattestedTail = unattestedFrom !== undefined && last !== undefined && unattestedFrom <= last
        ? { from: unattestedFrom, to: last }
        : null;

    return {
        ok: failures.length === 0,
        attestedRange,
        unattestedTail,
        checkpointsVerified,
        keyKid,
        failures,
        terminal,
    };
}
