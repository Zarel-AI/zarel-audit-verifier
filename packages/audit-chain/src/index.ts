// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Nicolas Moreno
/**
 * @zarel-ai/audit-chain — dependency-free audit tamper-evidence primitives.
 *
 * The single source of: canonical JSON (shared with the signer that produces
 * checkpoints), the per-(tenant,log) chain hash, the checkpoint signable-message,
 * and the pure offline verifier. node:crypto only — no runtime dependencies.
 */

export { canonicalJson, serializeNumber, sortDeep, utf8Bytes } from './canonical-json.js';
export { canonicalEventEncode, ENCODING_VERSION, encodingVersionColumn, encodingVersionOf, UnsupportedEncodingVersionError, type ChainedEventContent } from './event-encode.js';
export {
    GENESIS,
    chainHash,
    buildCheckpointMessage,
    checkpointHash,
    CHECKPOINT_SCHEMA_VERSION_SEAL,
    GENESIS_B64,
    terminalKindForHead,
    type CheckpointSignable,
    type TerminalDescriptor,
} from './chain-hash.js';
export {
    verifyChain,
    verifyEd25519Raw,
    CHECKPOINT_KEY_PURPOSE,
    type TrustKey,
    type VerifierEventRow,
    type VerifierCheckpoint,
    type VerifyFailureReason,
    type CheckpointKeyFailure,
    type Verdict,
    type SeqRange,
} from './verify-chain.js';
export {
    verifyPublishedHeads,
    type PublishedHeadFailureReason,
    type PublishedHeadsVerdict,
} from './verify-published-heads.js';
export {
    verifyDecisionEvidence,
    type CarriedPlan,
    type CarriedVersion,
    type CitedVersion,
    type CitingEvent,
    type DecisionEvidenceFailure,
    type DecisionEvidenceFailureReason,
    type DecisionEvidenceReport,
    type DecisionEvidenceWhere,
    type SectionApprovalRecord,
    type VersionApproval,
} from './verify-decision-evidence.js';
export {
    verifyCustodyEvidence,
    replayCustodyObservations,
    CUSTODY_KEY_PURPOSE,
    CUSTODY_CHAIN_TENANT,
    CUSTODY_CHAIN_LOG,
    CUSTODY_SECTIONS,
    type CustodySection,
    type CustodyTrigger,
    type CustodyDrift,
    type CustodyEvidenceVerdict,
    type CustodyReplayFinding,
    type RecordedCustodyObservation,
} from './verify-custody-evidence.js';
