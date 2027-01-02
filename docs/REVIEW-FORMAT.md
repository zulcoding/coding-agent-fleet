# Review & work registration standard (dot/1)

1. **Every work is registered on an issue first.** No issue = no work. Issue title `[task]/[bug]/[calibration] ...`, body per template, one fenced JSON metadata block (`format: dot/1`).
2. **Every PR links its issue** (`Closes #N`), title `fix|feat|test|refactor|docs|chore(area): ...`, body per template. PR body is a current-state snapshot, not history.
3. **Verdicts are append-only comments.** First line `OVERALL <n>/100 PASS|HOLD`, the only /100 in the comment. raw=100-12P1-6P2-2P3; caps P1=84, P2=89, CI pending/red=84; OVERALL=min(raw,cap); gate 95, max 10 rounds/PR.
4. Verdict JSON: repo (`owner/name`), pr (PR number, or null + non-PR reason), reviewer, profile `<project>/typescript@<version>`, round, full head SHA, ci + ci_ref, audit anchors, findings[] (`id,p,at,case,fix,test`). Batch reviews identify each item independently (own repo/pr/head/round per item). New repo inherits same-stack profile, then builds its own.
5. Duplicate/confirmation of an existing verdict = RECEIPT, not a new round: `kind:"receipt"` with `canonical_message_id`, repo, pr, head, `overall_canonical`; no new score, no new round, never upgrades HOLD. Reconfirm = unscored comment, never upgrades HOLD. Outcome comment records comparator, delta, FP/FN, lifecycle sent/acked/applied/merged separately.
6. Extraction: raw Markdown body via API, never rendered HTML. Dedupe repo+PR+head+round; a duplicate that matches an existing verdict is recorded as a receipt (rule 5), not scored again. Invalid format = INVALID, never infer PASS. Historical scores are never overwritten.
7. This file is the self-contained contract for this repo (schema + examples below); canonical design record is maintained by the project owner (Astra Max design, 96/100) and is not required to produce a valid verdict.

## Verdict JSON contract (self-contained, dot/1 v2026-12-31)

Required fields, types strict (unknown fields allowed, missing/wrong type = INVALID, never infer PASS):

| Field | Type | Rule |
|---|---|---|
| format | string | exactly `dot/1` |
| kind | string | exactly `verdict` (receipts use the receipt contract below) |
| repo | string | `owner/name` of the reviewed repository |
| pr | integer or null | PR number; null only for a non-PR review, with the reason stated in prose |
| reviewer | string | non-empty, e.g. `dot` |
| profile | string | `<project>/typescript@<version>` |
| round | integer | >=1, increments per re-review of same PR |
| head | string | full 40-char commit SHA reviewed |
| ci | string | `pass` \| `fail` \| `pending` \| `missing` |
| ci_ref | array of positive integer run IDs, or null | ci=pass/fail: NON-EMPTY array, every ID a positive integer (empty list, 0, negative, non-integer = INVALID); ci=pending/missing: null |
| audit | array of string | NON-EMPTY; anchors actually checked. PASS additionally requires at least one audit entry naming the exact-head CI evidence (run ID or CI check result at `head`) — empty audit or PASS without CI anchor = INVALID |
| findings | array of object | each `{id,p,at,case,fix,test}` all strings, p in `P1\|P2\|P3`; empty array = no findings. `case` must demonstrate initial conditions, the supported/reachable path, and actual vs expected behaviour — a case missing any of the three is not a proven finding |
| raw, cap | integer | required when OVERALL >= 95: stated explicitly in prose and JSON, identical in both |
| overall | integer | `min(raw, cap)` when raw/cap are stated; must equal the OVERALL first line |
| semantic_hunt | array of string | required when OVERALL >= 95: 3-6 material checks incl. sibling sweep, identical to the prose hunt (see addendum below) |
| gate_eligible | boolean | `true` only for a complete PASS (OVERALL >= 95, exact-head CI pass, complete hunt); `false` for HOLD and for any incomplete-hunt verdict |

Score: raw = 100-12*P1-6*P2-2*P3; cap = 84 if any P1 or ci != pass, else 89 if any P2, else 100; OVERALL = min(raw, cap); PASS iff OVERALL >= 95 **and** exact-head CI passed **and** the semantic hunt is complete (3-6 checks incl. sibling sweep, identical in prose and JSON, with raw/cap identical in prose and JSON). A numeric score >= 95 with an incomplete or missing hunt (or missing raw/cap) is **HOLD / gate-ineligible, never PASS**; a verdict comment claiming PASS without raw, cap, or a complete `semantic_hunt` is INVALID. First line `OVERALL <n>/100 PASS|HOLD` is the only `/100` in the comment.

Example (valid, PASS — complete verdict comment; prose hunt and JSON `semantic_hunt` are identical, raw/cap identical in prose and JSON):
````markdown
OVERALL 100/100 PASS
example #1 R1 | 0123456789abcdef0123456789abcdef01234567 | example/typescript@v2026-12-31. Raw100 cap100; gate95 PASS. No findings. CI run 123456789 pass at exact head 0123456789abcdef0123456789abcdef01234567.

Semantic hunt:
1. Issue linkage: PR links its registered issue and the diff stays inside that issue's scope.
2. Scope/rollback: base-to-head diff read at exact head; no unrelated files, rollback is a plain revert.
3. Sibling sweep: sibling variants of the changed behaviour checked for the same defect class; none found.
4. CI: run 123456789 pass, job checked out exact head 0123456789abcdef0123456789abcdef01234567.

```json
{"format":"dot/1","kind":"verdict","repo":"example/example","pr":1,"reviewer":"dot","profile":"example/typescript@v2026-12-31","round":1,"head":"0123456789abcdef0123456789abcdef01234567","ci":"pass","ci_ref":[123456789],"audit":["diff read at exact head 0123456789abcdef0123456789abcdef01234567","CI run 123456789 pass at head 0123456789abcdef0123456789abcdef01234567"],"findings":[],"raw":100,"cap":100,"overall":100,"semantic_hunt":["Issue linkage: PR links its registered issue and the diff stays inside that issue's scope.","Scope/rollback: base-to-head diff read at exact head; no unrelated files, rollback is a plain revert.","Sibling sweep: sibling variants of the changed behaviour checked for the same defect class; none found.","CI: run 123456789 pass, job checked out exact head 0123456789abcdef0123456789abcdef01234567."],"gate_eligible":true}
```
````

Malformed examples (INVALID, not HOLD-with-score): missing `repo`, `pr`, or `head`; a duplicate scored as a new round instead of a receipt; a finding `case` without initial conditions / supported path / actual-vs-expected; `ci:"pass"` with `ci_ref:null` or `ci_ref:[]` or `ci_ref:[0]`; PASS with `audit:[]` or no exact-head CI anchor in audit; a second `/100` in prose; PASS (OVERALL >= 95) with `raw`, `cap`, or `semantic_hunt` missing, `semantic_hunt` outside 3-6 entries or not identical to the prose hunt, or prose raw/cap differing from JSON raw/cap. Schema validity (this contract) is distinct from verification: a schema-valid verdict still requires the reviewer/consumer to verify the cited CI run actually ran at `head` and passed — an unverifiable citation cannot support PASS.

## Semantic-hunt addendum (confirmed 2026-12-31 22:50 WIB)

Source: Dot mailbox `4e8f667c` reporting Rizky's confirmation of addendum `a0de3db3`.
Per-project profiles may be stricter; this addendum never loosens them.

1. A verdict >= 95 requires a semantic hunt of 3-6 material checks, including a sibling sweep
   (sibling variants of the checked behaviour), against the exact head.
2. The hunt is recorded identically in prose and in the `semantic_hunt` JSON field; raw and cap
   are stated explicitly and identically in prose and JSON.
3. Incomplete hunt = provisional/ineligible for the >=95 gate, not a final PASS, until the hunt
   is completed in a new append-only round. This holds despite a numeric score >= 95: such a
   verdict is HOLD with `gate_eligible:false`, and claiming PASS without a complete hunt
   (or without raw/cap) is INVALID, never inferred PASS.
4. No new numeric cap is authorized — cap94 is NOT authorized. Gate 95 and the existing caps
   (P1=84, P2=89, CI pending/red=84) are unchanged; OVERALL = min(raw, cap) as above.
5. Historical verdicts are append-only: never rescored, edited, or retroactively invalidated
   under this addendum.

## Identity/receipt/case addendum (confirmed 2027-01-02 00:46 WIB)

Source: Dot mailbox `a9af1faf` reporting Rizky's direct confirmation in Dot chat
2027-01-02 00:46 WIB (supersedes the PENDING status recorded 2027-01-01 21:56 WIB,
mailbox `9b1cd641`). Effective from the next review. Direct owner authorization is
review format only; it changes no gate, cap, round limit, or calibration baseline.

1. **Identity:** every verdict JSON includes `repo` (`owner/name`), `pr` (PR number,
   or null with the non-PR reason stated in prose), full 40-char `head` SHA, and
   `round`. In a batch review each item is identified independently — one identity
   block per item, never a shared/ambiguous identity across items.
2. **Receipt:** a duplicate or confirmation of an existing verdict is a RECEIPT, not
   a new round. Receipt JSON: `{"format":"dot/1","kind":"receipt",
   "canonical_message_id":"<id of the canonical verdict>","repo":"owner/name",
   "pr":<number|null>,"head":"<full SHA>","overall_canonical":<canonical OVERALL>}`.
   A receipt carries no new score and no new round, and never upgrades a HOLD.
3. **Case:** every finding `case` must demonstrate initial conditions, the
   supported/reachable path, and actual vs expected behaviour.
4. **Unchanged:** semantic hunt, gate 95, raw/cap, max-round policy, and the official
   calibration baseline. No retroactive rescoring and no claim of higher calibration;
   historical verdicts are append-only.
5. **Verification:** compliance is audited on the next 30 receipts/verdicts after
   2027-01-02 00:46 WIB (identity complete, receipts not scored as rounds, cases
   complete). Review briefs sent to Dot must request this format explicitly.

## CI sequence, same head (append-only)

1. Review before CI completes: verdict round N, ci=pending, cap 84, HOLD — even if source is clean.
2. CI completes on the SAME head: post a NEW verdict round N+1 with ci=pass/fail + ci_ref; never edit round N. History stays; latest round at exact head decides.
3. Head moves: all prior rounds are stale for merge; new round at new head required.
