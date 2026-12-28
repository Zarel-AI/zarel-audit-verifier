// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Nicolas Moreno
/**
 * verifyDecisionEvidence: an event's version resolves to the bytes carried for it, and to the
 * publication that made it live. Each tampering an issuer of the bundle could attempt — altered
 * version bytes, a dropped approval, a dropped publication, a dropped outcome — is reported at the
 * position it happened, and a clean bundle reports nothing. And each publication's plan (ADR-0150
 * D2) resolves to the bytes carried for it, and what was approved is the plan that was proposed.
 */

import { createHash } from 'node:crypto';
import { verifyDecisionEvidence, type CarriedPlan, type CarriedVersion, type CitingEvent, type DecisionEvidenceReport } from '../src/index.js';

const canonicalOf = (n: number): string => `{"timezone":"UTC","v":${n}}`;
const hashOf = (bytes: string): string => createHash('sha256').update(bytes, 'utf8').digest('hex');
const V1 = { hash: hashOf(canonicalOf(1)), canonical: canonicalOf(1) };
const V2 = { hash: hashOf(canonicalOf(2)), canonical: canonicalOf(2) };
/** A plan of `version`, its bytes made distinct by `n`. */
const planOf = (n: number, version: string): string => `{"changes":[],"counted_at":"2026-10-23T00:00:0${n}.000Z","findings":[],"proposed_hash":"${version}"}`;
const P1 = { digest: hashOf(planOf(1, V1.hash)), canonical: planOf(1, V1.hash) };
const P2 = { digest: hashOf(planOf(2, V2.hash)), canonical: planOf(2, V2.hash) };

const event = (seq: number, policyVersion: string | null, extra: Partial<CitingEvent['content']> = {}): CitingEvent => ({
    seq, content: { tenant_name: 'demo', instance_id: `i-${seq}`, policy_version: policyVersion, ...extra },
});

/** The publications chain: V1 published without approval at birth, V2 approved four-eyes by bea. */
const PUBLICATIONS: CitingEvent[] = [
    { seq: 1, content: { tenant_name: 'demo', instance_id: 'p1', event_type: 'publication.published', policy_version: V1.hash,
        payload: { hash: V1.hash, approval: 'published_without_approval', publisher: 'platform', as: 'owner_seed', plan: P1.digest } } },
    { seq: 2, content: { tenant_name: 'demo', instance_id: 'p2', event_type: 'publication.proposed', policy_version: V1.hash,
        payload: { base_hash: V1.hash, proposed_hash: V2.hash, requirements: { timezone: 'four_eyes' }, plan: P2.digest } } },
    { seq: 3, content: { tenant_name: 'demo', instance_id: 'p2', event_type: 'publication.approved', policy_version: V1.hash, actor: 'bea', actor_role: 'approver',
        payload: { sections: { timezone: { by: 'bea', role: 'approver', mode: 'four_eyes' } }, proposed_hash: V2.hash, plan: P2.digest } } },
    { seq: 4, content: { tenant_name: 'demo', instance_id: 'p2', event_type: 'publication.published', policy_version: V1.hash,
        payload: { hash: V2.hash, approval: 'approved', proposed_by: 'ann', sections: { timezone: { by: 'bea', role: 'approver', mode: 'four_eyes' } }, plan: P2.digest } } },
];

/** `PUBLICATIONS`, with the payload of the event at `seq` changed. */
const withPayload = (seq: number, change: (payload: Record<string, unknown>) => Record<string, unknown>): CitingEvent[] =>
    PUBLICATIONS.map((e) => (e.seq !== seq ? e : { ...e, content: { ...e.content, payload: change(e.content.payload as Record<string, unknown>) } }));

const EVENTS = [event(1, V1.hash), event(2, V1.hash), event(3, V2.hash), event(4, null)];

const verify = (over: { events?: CitingEvent[]; versions?: CarriedVersion[]; plans?: CarriedPlan[]; publications?: CitingEvent[]; log?: string; attestedTo?: number | null } = {}): DecisionEvidenceReport =>
    verifyDecisionEvidence({
        log: over.log ?? 'state_machine',
        events: over.events ?? EVENTS,
        versions: over.versions ?? [V1, V2],
        plans: over.plans ?? [P1, P2],
        publications: over.publications ?? PUBLICATIONS,
        // A checkpoint signs the whole publications chain, unless a case says otherwise.
        publicationsAttestedTo: over.attestedTo === undefined ? 4 : over.attestedTo,
    });

describe('verifyDecisionEvidence', () => {
    it('resolves every cited version to its bytes and the publication that made it live', () => {
        const report = verify();
        expect(report.ok).toBe(true);
        expect(report.failures).toEqual([]);
        expect(report.uncited).toBe(1);
        expect(report.versions).toEqual([
            { hash: V1.hash, resolved: true, citedBy: 2, firstSeq: 1,
                publications: [{ kind: 'published_without_approval', seq: 1, publisher: 'platform', as: 'owner_seed', plan: P1.digest }] },
            { hash: V2.hash, resolved: true, citedBy: 1, firstSeq: 3,
                publications: [{ kind: 'approved', seq: 4, proposedBy: 'ann', sections: [{ section: 'timezone', by: 'bea', role: 'approver', mode: 'four_eyes' }], plan: P2.digest }] },
        ]);
        expect(report.plans).toEqual({ cited: 2, resolved: 2 });
    });

    describe('the plans (ADR-0150 D2)', () => {
        it('altered plan bytes are reported against the plan, and it does not resolve', () => {
            const report = verify({ plans: [P1, { ...P2, canonical: planOf(3, V2.hash) }] });
            expect(report.failures).toEqual([{ where: 'plans', seq: -1, reason: 'plan_bytes_mismatch', hash: P2.digest }]);
            expect(report.plans).toEqual({ cited: 2, resolved: 1 });
        });

        it('a plan the bundle does not carry is unresolved, at each publication event citing it', () => {
            expect(verify({ plans: [P1] }).failures).toEqual([2, 3, 4].map((seq) => ({ where: 'publications', seq, reason: 'plan_unresolved', hash: P2.digest })));
        });

        it('a publication event naming no plan is reported: every proposal, approval and going live is of one', () => {
            const report = verify({ publications: withPayload(1, ({ plan: _plan, ...rest }) => rest) });
            expect(report.failures).toEqual([{ where: 'publications', seq: 1, reason: 'plan_missing' }]);
        });

        /** Another plan of the same version V2: the bytes differ, the version they plan does not. */
        const P2B = { digest: hashOf(planOf(5, V2.hash)), canonical: planOf(5, V2.hash) };

        it('an approval of another plan than the one proposed approved something else', () => {
            const report = verify({ publications: withPayload(3, (payload) => ({ ...payload, plan: P2B.digest })), plans: [P1, P2, P2B] });
            expect(report.failures).toEqual([{ where: 'publications', seq: 3, reason: 'approval_of_another_plan', hash: P2B.digest }]);
        });

        it('a wait for records is held to the proposal\'s plan too, and is no approval of its own', () => {
            const waits = (plan: string): CitingEvent[] => [...PUBLICATIONS.slice(0, 3), { seq: 4, content: { tenant_name: 'demo', instance_id: 'p2', event_type: 'publication.awaiting_records', policy_version: V1.hash,
                payload: { proposed_hash: V2.hash, plan, findings: [] } } }, { ...PUBLICATIONS[3]!, seq: 5 }];
            expect(verify({ publications: waits(P2.digest), attestedTo: 5 })).toMatchObject({ ok: true, failures: [] });
            expect(verify({ publications: waits(P2B.digest), plans: [P1, P2, P2B], attestedTo: 5 }).failures)
                .toEqual([{ where: 'publications', seq: 4, reason: 'approval_of_another_plan', hash: P2B.digest }]);
        });

        it('an approved publication that goes live with another plan than the one proposed is reported', () => {
            const report = verify({ publications: withPayload(4, (payload) => ({ ...payload, plan: P2B.digest })), plans: [P1, P2, P2B] });
            expect(report.failures).toEqual([{ where: 'publications', seq: 4, reason: 'approval_of_another_plan', hash: P2B.digest }]);
        });

        it('a plan of another version than the one its event names is reported at each event citing it', () => {
            // p2's proposal, approval and going live all cite a plan whose bytes plan V1.
            const elsewhere = { digest: hashOf(planOf(3, V1.hash)), canonical: planOf(3, V1.hash) };
            const publications = [2, 3, 4].reduce((events, seq) => events.map((e) => (e.seq !== seq ? e
                : { ...e, content: { ...e.content, payload: { ...(e.content.payload as Record<string, unknown>), plan: elsewhere.digest } } })), PUBLICATIONS);
            expect(verify({ publications, plans: [P1, elsewhere] }).failures)
                .toEqual([2, 3, 4].map((seq) => ({ where: 'publications', seq, reason: 'plan_of_another_version', hash: elsewhere.digest })));
        });

        it('a slice of the chain without the proposal does not judge its approval against it', () => {
            // A ranged export from seq 3: the proposal is not in it, so what it proposed is unknown.
            expect(verify({ publications: PUBLICATIONS.filter((e) => e.seq !== 2) }).failures).toEqual([]);
        });

        it('a publication that went live as it was made is held to no proposal', () => {
            expect(verify({ publications: [PUBLICATIONS[0]!], events: [event(1, V1.hash)] }).failures).toEqual([]);
        });
    });

    it('altered version bytes are reported against the version, at the first event that cites it', () => {
        const report = verify({ versions: [V1, { ...V2, canonical: canonicalOf(3) }] });
        expect(report.ok).toBe(false);
        expect(report.failures).toEqual([{ where: 'versions', seq: 3, reason: 'version_bytes_mismatch', hash: V2.hash }]);
        expect(report.versions.find((v) => v.hash === V2.hash)?.resolved).toBe(false);
    });

    it('a cited version the bundle does not carry is unresolved, at the first event citing it', () => {
        const report = verify({ versions: [V1] });
        expect(report.failures).toEqual([{ where: 'events', seq: 3, reason: 'version_unresolved', hash: V2.hash }]);
    });

    it('a dropped approval is reported at the publication that names it', () => {
        const report = verify({ publications: PUBLICATIONS.filter((e) => e.seq !== 3) });
        expect(report.failures).toEqual([{ where: 'publications', seq: 4, reason: 'approval_missing', hash: V2.hash }]);
    });

    it('an approval recorded in another role, or by someone else, is not the one the publication names', () => {
        const approval = PUBLICATIONS[2]!;
        const forged = { ...approval, content: { ...approval.content,
            payload: { ...approval.content.payload as Record<string, unknown>, sections: { timezone: { by: 'ann', role: 'approver', mode: 'four_eyes' } } } } };
        expect(verify({ publications: [PUBLICATIONS[0]!, PUBLICATIONS[1]!, forged, PUBLICATIONS[3]!] }).failures)
            .toEqual([{ where: 'publications', seq: 4, reason: 'approval_missing', hash: V2.hash }]);
    });

    it('a publication no checkpoint signs yet is not believed: the version it made live is unattested', () => {
        // Seq 3 and 4 — bea's approval and V2 going live — are the tail: hash-consistent, signed by
        // nobody, and so exactly what whoever writes the chain could have appended.
        const report = verify({ attestedTo: 2 });
        expect(report.ok).toBe(false);
        expect(report.failures).toEqual([{ where: 'events', seq: 3, reason: 'publication_unattested', hash: V2.hash }]);
        expect(report.versions.find((v) => v.hash === V2.hash)?.publications).toEqual([]);
        // With no checkpoint at all, nothing in the chain is believed.
        expect(verify({ attestedTo: null }).failures.map((f) => f.reason)).toEqual(['publication_unattested', 'publication_unattested']);
    });

    it('an approval recorded after the version went live approved nothing that ran', () => {
        // bea's approval moved after the publication that names it: both are in the chain, in the
        // wrong order.
        const late = { ...PUBLICATIONS[2]!, seq: 5 };
        const report = verify({ publications: [PUBLICATIONS[0]!, PUBLICATIONS[1]!, PUBLICATIONS[3]!, late], attestedTo: 5 });
        expect(report.failures).toEqual([{ where: 'publications', seq: 4, reason: 'approval_missing', hash: V2.hash }]);
    });

    it('a version no publication made live is reported at the first event citing it', () => {
        const report = verify({ publications: PUBLICATIONS.filter((e) => e.seq !== 4) });
        expect(report.failures).toEqual([{ where: 'events', seq: 3, reason: 'version_not_published', hash: V2.hash }]);
    });

    describe('the decisions chain', () => {
        const verdict = (seq: number, id: string, result: string): CitingEvent =>
            event(seq, V1.hash, { instance_id: id, event_type: 'decision.verdict', payload: { result } });
        const outcome = (seq: number, id: string): CitingEvent =>
            event(seq, V1.hash, { instance_id: id, event_type: 'decision.outcome', payload: { outcome: 'persisted' } });

        it('reports an admitted verdict with no outcome as open, at its seq — and nothing else', () => {
            const decisions = [verdict(1, 'a', 'allowed'), outcome(2, 'a'), verdict(3, 'b', 'allowed'), verdict(4, 'c', 'denied')];
            const report = verify({ log: 'decisions', events: decisions });
            expect(report.openVerdicts).toEqual([{ seq: 3, verdictId: 'b' }]);
            expect(report.ok).toBe(true);
        });

        it('an open verdict a reconciliation established is no longer open, and one still unknown is', () => {
            const reconciled = (seq: number, id: string, result: string): CitingEvent =>
                event(seq, V1.hash, { instance_id: id, event_type: 'decision.reconciliation', payload: { result } });
            const decisions = [verdict(1, 'a', 'allowed'), reconciled(2, 'a', 'still_unknown'), verdict(3, 'b', 'allowed'), reconciled(4, 'b', 'confirmed'), verdict(5, 'c', 'allowed'), reconciled(6, 'c', 'failed')];
            expect(verify({ log: 'decisions', events: decisions }).openVerdicts).toEqual([{ seq: 1, verdictId: 'a' }]);
        });

        it('a dropped outcome leaves its verdict open', () => {
            const decisions = [verdict(1, 'a', 'allowed'), outcome(2, 'a')];
            expect(verify({ log: 'decisions', events: decisions }).openVerdicts).toEqual([]);
            expect(verify({ log: 'decisions', events: decisions.slice(0, 1) }).openVerdicts).toEqual([{ seq: 1, verdictId: 'a' }]);
        });

        it('only the decisions chain is read for verdicts', () => {
            expect(verify({ events: [verdict(1, 'a', 'allowed')] }).openVerdicts).toEqual([]);
        });
    });
});
