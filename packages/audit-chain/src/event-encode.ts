// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Nicolas Moreno
/**
 * Canonical event content encoder.
 *
 * Encodes the application-authored, immutable fields of an event into a
 * deterministic, language-neutral byte sequence. The rule is simple and
 * divergence-proof: the hash covers EXACTLY the fields the application itself
 * supplies when it writes the event. Every field the storage layer stamps on its
 * own is EXCLUDED — `id` (random), `created_*`/`updated_*`/`deleted_*` (stamped at
 * write time, so the application cannot know them before hashing), and
 * `trace_id`/`parent_trace_id` (taken from the request's tracing context, not from
 * the event). The chain still binds every domain-semantic field + the
 * `seq`/`prev_hash` ordering — soft-delete leaves the chain verifiable while the
 * verifier flags the soft-deleted event as an anomaly separately.
 *
 * `canonicalJson` recursively sorts every key (including inside the nested JSON
 * sub-value `payload`), so the byte output is
 * order-independent of how the object was constructed — the write-path and the
 * offline verifier produce identical bytes for the same logical content.
 */

import { canonicalJson, utf8Bytes } from './canonical-json.js';

/**
 * The immutable content of a chained event, whichever log it is in (the closed set is
 * data-access's `AUDIT_LOG_NAMES`): `state_machine` (a record moving between states)
 * populates the transition fields; `flows` (the steps of a multi-step flow) populates
 * the flow fields; every other log names its event by `event_type`. Absent fields are
 * simply omitted (never serialized) so each log has a stable shape.
 */
export interface ChainedEventContent {
    readonly tenant_name: string;
    readonly instance_id: string;
    // state_machine log
    readonly field_name?: string | null;
    readonly from_state?: string | null;
    readonly to_state?: string | null;
    // flows log (`event_type` is every log's but state_machine's)
    readonly event_type?: string | null;
    readonly step_name?: string | null;
    readonly output_key?: string | null;
    readonly duration_ms?: number | null;
    /**
     * Which run of the flow instance wrote the event. Hashed like every other application-set
     * field: readers scope a compliance verdict by it, so it has to be as tamper-evident as the
     * step name it qualifies.
     */
    readonly attempt?: number | null;
    // common. actor/actor_role: set by state_machine and by every log that records a
    // decision, never by flows or channels. policy_version: set on every event (ADR-0149).
    readonly actor?: string | null;
    readonly actor_role?: string | null;
    readonly payload?: unknown;
    readonly policy_version?: string | null;
    /**
     * Which encoding of this content the hash covers. ABSENT means version 1: every row written
     * before the field existed was hashed without it, so a row's NULL column is that absence and
     * never a rewrite. A version above {@link ENCODING_VERSION} is a row a LATER release wrote, and
     * this encoder refuses it by name rather than hash it as something it is not.
     */
    readonly encoding_version?: number | null;
    // EXCLUDED (stamped by the storage layer): id, created_*, updated_*, deleted_*,
    // trace_id, parent_trace_id. See the module doc.
}

/** Drop keys whose value is `undefined` (an absent field) while preserving explicit `null`. */
function definedOnly(content: ChainedEventContent): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(content)) {
        if (value !== undefined) {
            out[key] = value;
        }
    }
    return out;
}

/**
 * The encoding every new event is written under. A release that changes how content becomes bytes adds
 * the next version to {@link ENCODERS}, raises this, and keeps every earlier encoder: a verifier reads
 * every version until retention purges the rows written under it (a migration never rewrites one).
 */
export const ENCODING_VERSION = 1;

/** Version 1: the application-set fields, canonical JSON. */
function encodeV1(content: Record<string, unknown>): Uint8Array {
    return utf8Bytes(canonicalJson(content));
}

const ENCODERS: ReadonlyMap<number, (content: Record<string, unknown>) => Uint8Array> = new Map([[1, encodeV1]]);

/** A row names an encoding this build has no encoder for: written by a later release, or not a version at all. */
export class UnsupportedEncodingVersionError extends Error {
    constructor(readonly version: unknown) {
        super('audit event encoding version is not one this verifier knows: the row was written by a later release, or names no version');
        this.name = 'UnsupportedEncodingVersionError';
    }
}

/** What a row's `encoding_version` column holds for `version`: NULL for 1, which is how it was always hashed. */
export function encodingVersionColumn(version: number): number | null {
    return version === 1 ? null : version;
}

/** The version a stored `encoding_version` (NULL or absent: 1) names. */
export function encodingVersionOf(stored: number | null | undefined): number {
    return stored ?? 1;
}

export function canonicalEventEncode(content: ChainedEventContent): Uint8Array {
    const { encoding_version: stored, ...hashed } = definedOnly(content) as Record<string, unknown> & { encoding_version?: number | null };
    // The value is whatever a bundle's JSON holds, so it is looked up as itself, never as a property name.
    const version: unknown = encodingVersionOf(stored);
    const encode = typeof version === 'number' && Number.isInteger(version) ? ENCODERS.get(version) : undefined;
    if (encode === undefined) throw new UnsupportedEncodingVersionError(version);
    // Version 1 is the shape every earlier row was hashed in, so its key stays out of the bytes;
    // a later version names itself inside what it covers.
    return encode(version === 1 ? hashed : { ...hashed, encoding_version: version });
}
