// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Nicolas Moreno
/**
 * The custody chain's segment a tenant's evidence bundle carries, verified offline (ADR-0154).
 *
 * "Nothing else wrote the contract during Z" is a claim made to a tenant's auditor, and the custody chain is
 * what it rests on. The auditor already holds a signed bundle and verifies it with one verifier, so the
 * chain travels in the bundle: this is the one place that judges it. PURE — no network, no database — and the
 * single statement of the custody replay (ADR-0154 D5), which the observer runs over the same function.
 *
 * Three questions, answered in order, each only if the one before held:
 *   1. does the segment's chain recompute, and does the custody seat's key sign its checkpoints?
 *   2. does replaying the recorded bootstrap shas from one observation reproduce the next?
 *   3. which comparison of the live `contract` tables named the bundle's own tenant, by its reference?
 */

import { verifyChain, type TrustKey, type VerifierCheckpoint, type VerifierEventRow, type Verdict } from './verify-chain.js';

/** The purpose a trust key must declare to attest the custody chain's checkpoints (ADR-0154 D3). */
export const CUSTODY_KEY_PURPOSE = 'custody';

/** The reserved name the one deployment-wide chain is keyed by (ADR-0154 D2); no tenant holds it. */
export const CUSTODY_CHAIN_TENANT = 'zarel-custody';

/** The log the chain is. */
export const CUSTODY_CHAIN_LOG = 'custody';

/** The sections an observation digests (ADR-0154 D4), so a difference is named to one. */
export const CUSTODY_SECTIONS = ['schema', 'relation', 'acl', 'policy', 'role'] as const;
export type CustodySection = (typeof CUSTODY_SECTIONS)[number];

/** What caused an observation: a bootstrap that moved the applied sha, or the hourly pass. */
export type CustodyTrigger = 'bootstrap' | 'hourly';

/** An observation as the chain recorded it, in chain order. */
export interface RecordedCustodyObservation {
    readonly instanceId: string;
    readonly hash: string;
    readonly appliedSha: string;
    readonly trigger: CustodyTrigger;
    readonly sections: Readonly<Record<CustodySection, string>>;
}

/** A finding the replay names. */
export type CustodyReplayFinding =
    | { readonly kind: 'drift'; readonly between: readonly [string, string]; readonly sections: ReadonlyArray<CustodySection> }
    /** The recorded trigger contradicts the recorded shas: a `hourly` that moved the sha, or a `bootstrap` that did not. */
    | { readonly kind: 'trigger-mismatch'; readonly between: readonly [string, string]; readonly recorded: CustodyTrigger };

/**
 * The findings between every consecutive pair; empty means the recorded history replays.
 *
 * Between two observations that recorded the SAME applied sha no bootstrap ran, so a different hash is drift
 * in the interval, named to the sections whose digests moved. A moved sha is a bootstrap: the declaration
 * changed on purpose, and what it produced is the observation's own claim, never drift. The cadence is the
 * declared resolution: drift that appears and is gone between two observations is not seen, and no claim here
 * says it is.
 */
export function replayCustodyObservations(observations: ReadonlyArray<RecordedCustodyObservation>): CustodyReplayFinding[] {
    const findings: CustodyReplayFinding[] = [];
    for (let i = 1; i < observations.length; i += 1) {
        const previous = observations[i - 1];
        const next = observations[i];
        if (previous === undefined || next === undefined) continue;
        const between = [previous.instanceId, next.instanceId] as const;
        const shaMoved = previous.appliedSha !== next.appliedSha;
        if (shaMoved !== (next.trigger === 'bootstrap')) {
            findings.push({ kind: 'trigger-mismatch', between, recorded: next.trigger });
        }
        if (!shaMoved && previous.hash !== next.hash) {
            findings.push({
                kind: 'drift',
                between,
                sections: CUSTODY_SECTIONS.filter((section) => previous.sections[section] !== next.sections[section]),
            });
        }
    }
    return findings;
}

/** One tenant the comparison found moved with no publication: its opaque reference, never its name. */
export interface CustodyDrift {
    readonly reference: string;
    readonly version: string | null;
    readonly tables: ReadonlyArray<string>;
}

/** The segment's verdict: the chain's, the replay's, and what it says of the bundle's own tenant. */
export type CustodyEvidenceVerdict =
    /** The bundle carries no custody event: nothing is claimed, and nothing is refused. */
    | { readonly status: 'empty' }
    | {
        readonly status: 'verified' | 'failed';
        readonly chain: Verdict;
        /** What the replay named; empty when the recorded history replays. */
        readonly replay: ReadonlyArray<CustodyReplayFinding>;
        readonly observations: number;
        readonly comparisons: number;
        /** The comparisons that named the bundle's own tenant, by the reference the bundle carries for it. `null`: the bundle carries none. */
        readonly ownDrift: ReadonlyArray<{ readonly seq: number; readonly drift: CustodyDrift }> | null;
        /** Why a recorded payload could not be read, by seq: a segment whose events do not parse is not verified. */
        readonly malformed: ReadonlyArray<number>;
    };

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function observationOf(ev: VerifierEventRow): RecordedCustodyObservation | null {
    const p = ev.content.payload;
    if (!isRecord(p) || typeof p.hash !== 'string' || typeof p.applied_sha !== 'string' || !isRecord(p.sections)) return null;
    if (p.trigger !== 'bootstrap' && p.trigger !== 'hourly') return null;
    const sections = p.sections;
    const digests: Partial<Record<CustodySection, string>> = {};
    for (const section of CUSTODY_SECTIONS) {
        const digest = sections[section];
        if (typeof digest !== 'string') return null;
        digests[section] = digest;
    }
    return { instanceId: ev.content.instance_id, hash: p.hash, appliedSha: p.applied_sha, trigger: p.trigger, sections: digests as Record<CustodySection, string> };
}

function driftOf(ev: VerifierEventRow): ReadonlyArray<CustodyDrift> | null {
    const p = ev.content.payload;
    if (!isRecord(p) || !Array.isArray(p.drifted)) return null;
    const drifts: CustodyDrift[] = [];
    for (const entry of p.drifted as unknown[]) {
        if (!isRecord(entry) || typeof entry.reference !== 'string' || !Array.isArray(entry.tables)) return null;
        if (entry.version !== null && typeof entry.version !== 'string') return null;
        drifts.push({ reference: entry.reference, version: entry.version, tables: entry.tables.filter((t): t is string => typeof t === 'string') });
    }
    return drifts;
}

/**
 * Verify the custody segment of a bundle: the chain, its checkpoints under the custody key, the replay, and
 * the comparisons that named the bundle's own tenant. `reference` is the opaque reference the bundle carries
 * for ITS tenant (`null` when it carries none): the bundle reveals no other tenant's.
 */
export function verifyCustodyEvidence(input: {
    readonly events: ReadonlyArray<VerifierEventRow>;
    readonly checkpoints: ReadonlyArray<VerifierCheckpoint>;
    readonly keys: ReadonlyArray<TrustKey>;
    readonly reference: string | null;
}): CustodyEvidenceVerdict {
    if (input.events.length === 0 && input.checkpoints.length === 0) return { status: 'empty' };
    const chain = verifyChain({
        events: input.events,
        checkpoints: input.checkpoints,
        keys: input.keys,
        expected: { tenantName: CUSTODY_CHAIN_TENANT, logName: CUSTODY_CHAIN_LOG },
        keyPurpose: CUSTODY_KEY_PURPOSE,
        segment: true,
    });
    const ordered = [...input.events].sort((a, b) => a.seq - b.seq);
    const observations: RecordedCustodyObservation[] = [];
    const ownDrift: Array<{ seq: number; drift: CustodyDrift }> = [];
    const malformed: number[] = [];
    let comparisons = 0;
    for (const ev of ordered) {
        if (ev.content.event_type === 'custody.observed') {
            const observation = observationOf(ev);
            if (observation === null) malformed.push(ev.seq); else observations.push(observation);
        } else if (ev.content.event_type === 'custody.contract_compared') {
            comparisons += 1;
            const drifts = driftOf(ev);
            if (drifts === null) { malformed.push(ev.seq); continue; }
            for (const drift of drifts) {
                if (input.reference !== null && drift.reference === input.reference) ownDrift.push({ seq: ev.seq, drift });
            }
        } else {
            malformed.push(ev.seq);
        }
    }
    const replay = replayCustodyObservations(observations);
    const ok = chain.ok && replay.length === 0 && malformed.length === 0;
    return {
        status: ok ? 'verified' : 'failed',
        chain, replay, observations: observations.length, comparisons,
        ownDrift: input.reference === null ? null : ownDrift,
        malformed,
    };
}
