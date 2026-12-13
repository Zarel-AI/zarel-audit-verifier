# Changelog

## 2.0.0

### Breaking

- `ChainedEventContent` no longer has a `rule_evaluations` member, and the canonical event encoding
  (encoding version 1) no longer covers it. The member recorded which transition-edge rules passed;
  edges carry no rules any more, so every row had it as `null`, and a `null` member was still
  hashed as `"rule_evaluations":null`.
- Because that key is gone from the bytes, **every event hash version 1 produces differs from
  1.0.x's**, and the four golden vectors moved. A chain written under 1.0.x does not verify under
  2.0.0, and the reverse. No version-2 encoder was added and no 1.x encoder is kept: no deployment
  held a real chain when this was decided, so there is no row that a kept encoder would verify.
