// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Nicolas Moreno
/**
 * Offline verification of the DECISION a chained event cites: which version of the contract
 * decided it, and who let that version run. PURE — no network, no database, `node:crypto` only.
 *
 * Every event cites, as `policy_version`, the SHA-256 of the canonical bytes of the contract version
 * that decided it. An evidence bundle carries those bytes, and the tenant's `publications` chain,
 * which records each version going live: approved section by section (who, in which role, and
 * whether by another approver or as the only one) or published without approval. This joins the
 * two — *the event ran under H* with *H went live, approved by X in role R* — and reports:
 *
 *   - a version whose bytes do not hash to the version they are carried as;
 *   - a cited version the bundle does not carry, or that no publication made live;
 *   - an approved publication whose section approvals are not each recorded as an approval of it;
 *   - a plan whose bytes do not hash to the digest they are carried as, a publication event that
 *     cites no plan or one the bundle does not carry, a plan of another version than the one its
 *     event names, and an approval, or an approved publication, of another plan than the one its
 *     proposal was made with (ADR-0150 D2: what the approver saw is part of what they approved);
 *   - for the `decisions` chain, every verdict that admitted a write and has no outcome (open).
 *
 * The chains themselves are verified by `verifyChain`, which the caller runs on both; this reads
 * their content and trusts it exactly as far as that verdict does: only the publications a
 * verified checkpoint attests count, and a version made live only after it fails
 * `publication_unattested`.
 */

import { createHash } from 'node:crypto';
import type { ChainedEventContent } from './event-encode.js';

/** A contract version as a bundle carries it: the hash, and the canonical bytes it is the hash of. */
export interface CarriedVersion {
    readonly hash: string;
    readonly canonical: string;
}

/** A publication's plan as a bundle carries it (ADR-0150 D2): the digest, and the canonical bytes it is the digest of. */
export interface CarriedPlan {
    readonly digest: string;
    readonly canonical: string;
}

/** An event of a chain, as far as this reads it. */
export interface CitingEvent {
    readonly seq: number;
    readonly content: ChainedEventContent;
}

/** Which chain or set a failure is positioned in. */
export type DecisionEvidenceWhere = 'events' | 'publications' | 'versions' | 'plans';

export type DecisionEvidenceFailureReason =
    /** A carried version's bytes do not hash to the hash it is carried as. */
    | 'version_bytes_mismatch'
    /** An event cites a version the bundle does not carry. */
    | 'version_unresolved'
    /** An event cites a version no publication in the bundle made live. */
    | 'version_not_published'
    /** An approved publication names a section approval no approval of it records. */
    | 'approval_missing'
    /**
     * An event cites a version only a publication no checkpoint signs yet made live: what the tail
     * of the publications chain says is believed by nobody, so the approval is not verified.
     */
    | 'publication_unattested'
    /** A carried plan's bytes do not hash to the digest it is carried as. */
    | 'plan_bytes_mismatch'
    /** A publication event names no plan: every proposal, approval and going live is of one. */
    | 'plan_missing'
    /** A publication event cites a plan the bundle does not carry. */
    | 'plan_unresolved'
    /**
     * An approval, or the going live it completed, names another plan than the one its proposal was
     * made with: what was approved is not what was proposed.
     */
    | 'approval_of_another_plan'
    /** A publication event cites a plan whose bytes plan another version than the one it names. */
    | 'plan_of_another_version';

export interface DecisionEvidenceFailure {
    readonly where: DecisionEvidenceWhere;
    /** The position in `where`'s chain; for a version, the first event that cites it. */
    readonly seq: number;
    readonly reason: DecisionEvidenceFailureReason;
    /** The version concerned, or for a plan's failure the plan's digest, when there is one. */
    readonly hash?: string;
}

/** One section's approval, as the publication that made a version live records it. */
export interface SectionApprovalRecord {
    readonly section: string;
    readonly by: string;
    readonly role: string;
    /** `four_eyes` (another approver approved it) or `sole_principal` (its proposer, the only approver). */
    readonly mode: string;
}

/** How a version went live. */
export type VersionApproval =
    | { readonly kind: 'approved'; readonly seq: number; readonly proposedBy: string; readonly sections: readonly SectionApprovalRecord[]; readonly plan: string }
    | { readonly kind: 'published_without_approval'; readonly seq: number; readonly publisher: string; readonly as: string; readonly plan: string };

/** A version the events cite, and what the bundle says about it. */
export interface CitedVersion {
    readonly hash: string;
    /** The bundle carries bytes that hash to it. */
    readonly resolved: boolean;
    /** Every publication that made it live, in chain order. Empty when none did. */
    readonly publications: readonly VersionApproval[];
    /** How many events cite it, and the first. */
    readonly citedBy: number;
    readonly firstSeq: number;
}

export interface DecisionEvidenceReport {
    readonly ok: boolean;
    readonly versions: readonly CitedVersion[];
    /** Events that cite no version: appended before their chain carried one. */
    readonly uncited: number;
    /** `decisions` chain only: verdicts that admitted an action, record no outcome, and no reconciliation established. */
    readonly openVerdicts: readonly { readonly seq: number; readonly verdictId: string }[];
    /** The plans the believed publication events cite, and how many of them the bundle resolves to bytes. */
    readonly plans: { readonly cited: number; readonly resolved: number };
    readonly failures: readonly DecisionEvidenceFailure[];
}

const sha256Hex = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex');

const record = (value: unknown): Readonly<Record<string, unknown>> =>
    value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {};

/** The events of a publication that name the plan it was made with. */
const PLANNED_EVENTS: ReadonlySet<string | null | undefined> = new Set(['publication.proposed', 'publication.approved', 'publication.awaiting_records', 'publication.published']);

const text = (value: unknown): string => (typeof value === 'string' ? value : '');

/** The version a plan's bytes plan (its `proposed_hash`); empty when they say none. */
function plannedVersionOf(canonical: string): string {
    try {
        return text(record(JSON.parse(canonical) as unknown).proposed_hash);
    } catch {
        return '';
    }
}

/** The section approvals a publication event names (`{ <section>: { by, role, mode } }`). */
function sectionsOf(value: unknown): SectionApprovalRecord[] {
    return Object.entries(record(value))
        .map(([section, approval]) => {
            const a = record(approval);
            return { section, by: text(a.by), role: text(a.role), mode: text(a.mode) };
        })
        .sort((x, y) => x.section.localeCompare(y.section));
}

/**
 * Join the events of one chain to the versions they cite and the publications that made those
 * versions live. `log` names the chain `events` come from; `publications` is the tenant's
 * `publications` chain, as the bundle carries it.
 */
export function verifyDecisionEvidence(input: {
    readonly log: string;
    readonly events: ReadonlyArray<CitingEvent>;
    readonly versions: ReadonlyArray<CarriedVersion>;
    /** The plans the bundle carries (`plans.json`); none when it carries none. */
    readonly plans: ReadonlyArray<CarriedPlan>;
    readonly publications: ReadonlyArray<CitingEvent>;
    /**
     * The last position of the publications chain a verified checkpoint attests (its verdict's
     * `attestedRange.to`), or null when none does. Only the events up to it are believed: the rest
     * is hash-consistent and signed by nobody, so whoever writes the chain could have written it.
     */
    readonly publicationsAttestedTo: number | null;
}): DecisionEvidenceReport {
    const failures: DecisionEvidenceFailure[] = [];
    const events = [...input.events].sort((a, b) => a.seq - b.seq);
    const sorted = [...input.publications].sort((a, b) => a.seq - b.seq);
    const attestedTo = input.publicationsAttestedTo;
    const publications = sorted.filter((e) => attestedTo !== null && e.seq <= attestedTo);
    /** The versions only an unattested publication made live. */
    const liveUnattested = new Set(sorted
        .filter((e) => (attestedTo === null || e.seq > attestedTo) && e.content.event_type === 'publication.published')
        .map((e) => text(record(e.content.payload).hash)));

    // 1. Each version the events cite, with the first event that cites it.
    const cited = new Map<string, { count: number; firstSeq: number }>();
    let uncited = 0;
    for (const ev of events) {
        const hash = ev.content.policy_version;
        if (typeof hash !== 'string' || hash === '') {
            uncited += 1;
            continue;
        }
        const seen = cited.get(hash);
        if (seen === undefined) cited.set(hash, { count: 1, firstSeq: ev.seq });
        else seen.count += 1;
    }

    // 2. The carried bytes, each recomputed: a version is what its bytes hash to, never what the
    // bundle calls it.
    const resolved = new Set<string>();
    for (const v of input.versions) {
        if (sha256Hex(v.canonical) === v.hash) {
            resolved.add(v.hash);
        } else {
            const firstSeq = cited.get(v.hash)?.firstSeq ?? -1;
            failures.push({ where: 'versions', seq: firstSeq, reason: 'version_bytes_mismatch', hash: v.hash });
        }
    }
    const carried = new Set(input.versions.map((v) => v.hash));

    // 3. What the publications chain records: each version made live, and each approval given.
    // Each approval with the position it was recorded at: an approval counts for a publication only
    // when it precedes the publication's going live — one recorded after it approved nothing that ran.
    const approvalsByPublication = new Map<string, Array<SectionApprovalRecord & { readonly seq: number }>>();
    for (const ev of publications) {
        if (ev.content.event_type !== 'publication.approved') continue;
        const list = approvalsByPublication.get(ev.content.instance_id) ?? [];
        list.push(...sectionsOf(record(ev.content.payload).sections).map((a) => ({ ...a, seq: ev.seq })));
        approvalsByPublication.set(ev.content.instance_id, list);
    }
    const madeLive = new Map<string, VersionApproval[]>();
    for (const ev of publications) {
        if (ev.content.event_type !== 'publication.published') continue;
        const payload = record(ev.content.payload);
        const hash = text(payload.hash);
        let approval: VersionApproval;
        if (payload.approval === 'approved') {
            const sections = sectionsOf(payload.sections);
            approval = { kind: 'approved', seq: ev.seq, proposedBy: text(payload.proposed_by), sections, plan: text(payload.plan) };
            // Each section approval the publication names is one an approval of it recorded.
            const given = approvalsByPublication.get(ev.content.instance_id) ?? [];
            for (const s of sections) {
                if (!given.some((g) => g.seq < ev.seq && g.section === s.section && g.by === s.by && g.role === s.role && g.mode === s.mode)) {
                    failures.push({ where: 'publications', seq: ev.seq, reason: 'approval_missing', hash });
                }
            }
        } else {
            approval = { kind: 'published_without_approval', seq: ev.seq, publisher: text(payload.publisher), as: text(payload.as), plan: text(payload.plan) };
        }
        madeLive.set(hash, [...(madeLive.get(hash) ?? []), approval]);
    }

    // 4. The join: every cited version is carried, resolves, and was made live.
    const versions: CitedVersion[] = [];
    for (const [hash, { count, firstSeq }] of [...cited].sort((a, b) => a[1].firstSeq - b[1].firstSeq)) {
        if (!carried.has(hash)) failures.push({ where: 'events', seq: firstSeq, reason: 'version_unresolved', hash });
        const live = madeLive.get(hash) ?? [];
        if (live.length === 0) {
            failures.push({ where: 'events', seq: firstSeq, reason: liveUnattested.has(hash) ? 'publication_unattested' : 'version_not_published', hash });
        }
        versions.push({ hash, resolved: resolved.has(hash), publications: live, citedBy: count, firstSeq });
    }

    // 5. The plans (ADR-0150 D2): each carried plan is what its bytes hash to; every believed
    // proposal, approval, wait for records and going live names one the bundle carries; and an
    // approval, the wait it led to, or the going live it completed, names the plan its proposal was made with.
    // Each resolved plan with the version it plans, read from its own bytes.
    const resolvedPlans = new Map<string, string>();
    for (const plan of input.plans) {
        if (sha256Hex(plan.canonical) === plan.digest) resolvedPlans.set(plan.digest, plannedVersionOf(plan.canonical));
        else failures.push({ where: 'plans', seq: -1, reason: 'plan_bytes_mismatch', hash: plan.digest });
    }
    const carriedPlans = new Set(input.plans.map((plan) => plan.digest));
    const proposedPlan = new Map<string, string>();
    const citedPlans = new Set<string>();
    for (const ev of publications) {
        const type = ev.content.event_type;
        if (!PLANNED_EVENTS.has(type)) continue;
        const plan = text(record(ev.content.payload).plan);
        if (plan === '') {
            failures.push({ where: 'publications', seq: ev.seq, reason: 'plan_missing' });
            continue;
        }
        citedPlans.add(plan);
        if (!carriedPlans.has(plan)) failures.push({ where: 'publications', seq: ev.seq, reason: 'plan_unresolved', hash: plan });
        // The plan is of the version the event names: the one proposed, or the one that went live.
        const payload = record(ev.content.payload);
        const named = text(type === 'publication.published' ? payload.hash : payload.proposed_hash);
        const planned = resolvedPlans.get(plan);
        if (planned !== undefined && planned !== named) failures.push({ where: 'publications', seq: ev.seq, reason: 'plan_of_another_version', hash: plan });
        if (type === 'publication.proposed') {
            proposedPlan.set(ev.content.instance_id, plan);
            continue;
        }
        // A publication that went live as it was made has no proposal; one that was proposed is held
        // to it — where the bundle carries it: a slice of the chain that starts after a proposal
        // cannot say what it proposed, and is not read as saying something else.
        const wasProposed = type !== 'publication.published' || payload.approval === 'approved';
        const proposed = proposedPlan.get(ev.content.instance_id);
        if (wasProposed && proposed !== undefined && proposed !== plan) {
            failures.push({ where: 'publications', seq: ev.seq, reason: 'approval_of_another_plan', hash: plan });
        }
    }

    // 6. Open verdicts: a verdict that admitted an action records what then happened to it, under
    // the verdict's own id. One with no outcome is reported, never assumed to have committed, unless
    // a reconciliation established what happened to it; a `still_unknown` one established nothing.
    const openVerdicts: { seq: number; verdictId: string }[] = [];
    if (input.log === 'decisions') {
        const closes = (e: (typeof events)[number]): boolean => e.content.event_type === 'decision.outcome'
            || (e.content.event_type === 'decision.reconciliation' && ['confirmed', 'failed'].includes(String(record(e.content.payload).result)));
        const closed = new Set(events.filter(closes).map((e) => e.content.instance_id));
        for (const ev of events) {
            if (ev.content.event_type !== 'decision.verdict') continue;
            if (record(ev.content.payload).result !== 'allowed') continue;
            if (!closed.has(ev.content.instance_id)) openVerdicts.push({ seq: ev.seq, verdictId: ev.content.instance_id });
        }
    }

    failures.sort((a, b) => a.seq - b.seq);
    const plans = { cited: citedPlans.size, resolved: [...citedPlans].filter((plan) => resolvedPlans.has(plan)).length };
    return { ok: failures.length === 0, versions, uncited, openVerdicts, plans, failures };
}
