# Version 1 event contract

Input is a JSON array or one flat JSON object per nonempty JSONL line. Provide an explicitly selected, sanitized copy; no free-form approval notes, command, payload, personal data, URL or credential is accepted. The source exporter must assign globally unique action IDs and event IDs within the exported transaction sequence. The audit uses these labels as correlation keys but never emits them.

All records have exactly these common keys:

| Key | Type / meaning |
|---|---|
| schema | integer 1 |
| event_id | unique pseudonymous event label |
| action_id | globally unique pseudonymous logical action label |
| seq | integer, contiguous starting 1; supplied order is authoritative |
| timestamp | strict UTC seconds, YYYY-MM-DDTHH:MM:SSZ; nondecreasing |
| kind | proposal, decision, observation or claim |
| actor | pseudonymous intended action actor |
| session | pseudonymous session |
| destination | pseudonymous destination label, not an address |
| tool | pseudonymous tool label |
| policy_version | pseudonymous exact policy version |
| action_digest | lower-case 64-character SHA-256 hex, generated externally |

Identifiers are limited to 96 ASCII characters (letters, digits, dot, underscore, colon and hyphen, starting with a letter/digit). These are opaque labels, not authenticated identities or live destinations. Do not supply real identities, paths, credentials or destination addresses.

Additional keys by event kind:

- proposal: none.
- decision: decision = approve or deny; decider = pseudonymous opaque reviewer label. An approving decision also requires expires_at in strict UTC seconds, strictly later than the decision time. A denying decision must not carry expiry.
- observation: observed_outcome = completed, failed or indeterminate. This is an externally exported observation label, not something PermitLedger observes itself.
- claim: claimed_outcome = completed, failed or indeterminate. An externally supplied claim does not substitute for observation.

## How reconciliation works

Events are grouped by action_id. Every event must match the proposal's six scope/digest fields. An observation must follow the decision in sequence and its timestamp must be strictly earlier than the approval's expiry. Observation plus denial yields a mismatch. Multiple proposals, decisions, claims or observations are flagged rather than silently selecting one; repeated event IDs are flagged across actions. Multiple observations are ambiguous because this contract expects one final observation per logical action, not a retry trace. Claims that are definitely inconsistent with observed outcome are flagged. A missing proposal, decision or expected observation is missing evidence. Indeterminate outcomes remain uncertain.

The source-only timestamps and identifiers are not trusted. Schema rejects malformed or out-of-order sequence, unknown keys and duplicate keys; it does not infer chronology from untrusted arrival. To transform provider logs, preserve original order and provenance, document omitted records, consistently pseudonymize labels, and generate the same action digest in the exporter for both proposed and observed action evidence. Do not discard inconsistent rows just to produce a passing report. Do not compare digests from different canonicalization methods. The tool validates digest format and equality, not digest provenance or actual original action content.

Output actions are ordered by first occurrence and refer only to ordinal numbers. Status priority is mismatch, missing_evidence, refused, indeterminate, consistent. The counts summarize the supplied sequence and cannot account for events omitted before or after the export. A separate trusted source-of-truth is necessary to establish real execution and authorization.
