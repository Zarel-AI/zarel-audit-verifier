# Changelog

## 2.1.0 — unreleased

MINOR: a refusal that was missing is added (below); no encoding changes.

### Changed — a wait for records names its plan, as the approval and the going live do

`verifyDecisionEvidence` requires a `publication.awaiting_records` event to name the plan its proposal was made with, as it already required of `publication.approved` and `publication.published`. A bundle whose wait names another plan, or none, is refused (`approval_of_another_plan`, `plan_missing`).

### Changed — libsodium-wrappers 0.8

The package uses `libsodium-wrappers` 0.8, which ships its own types. No encoding changed: every event hash, every canonical form and the four golden vectors are byte-for-byte what 2.0.1 produced.

## 2.0.1 — 2026-12-18

### Changed — the declarations are bundled with `dts-bundle-generator`

The package's `.d.ts` is built by `dts-bundle-generator` and exports only what the entry exports. No runtime code and no encoding changed.

## 2.0.0

### Breaking

- `engines.node` is `>=22.12.0` (it was `>=18.0.0`). The public packages support Node 22 and later only, and their CI tests Node 22 and 24.
- `ChainedEventContent` no longer has a `rule_evaluations` member, and the canonical event encoding
  (encoding version 1) no longer covers it. The member recorded which transition-edge rules passed;
  edges carry no rules any more, so every row had it as `null`, and a `null` member was still
  hashed as `"rule_evaluations":null`.
- Because that key is gone from the bytes, **every event hash version 1 produces differs from
  1.0.x's**, and the four golden vectors moved. A chain written under 1.0.x does not verify under
  2.0.0, and the reverse. No version-2 encoder was added and no 1.x encoder is kept: no deployment
  held a real chain when this was decided, so there is no row that a kept encoder would verify.
