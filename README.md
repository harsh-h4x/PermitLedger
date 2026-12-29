# PermitLedger

A local Python library, CLI and optional MCP server for reviewing sanitized approval-event exports after execution. It correlates proposal, decision, observation and optional claim records, checks SHA-256 action-digest bindings and exact scope labels, and classifies missing evidence, denials, mismatches and uncertain results. It never grants approvals or executes actions.

## Why this matters

Invocation logs, approval decisions and claims of success are not equivalent evidence of authorized execution. PermitLedger organizes the evidence consistently without revealing submitted action IDs, digests, destinations, actor labels or session labels in its output.

Unlike a live approval gate, it has no executor, write capability, policy override or authentication capability. Adjacent projects include [mcp-approvals](https://github.com/marklynd/mcp-approvals) and [approval-gate-mcp](https://github.com/itcustomsolution/approval-gate-mcp), which focus on requesting/recording approvals and enforcing them through trusted execution components. This project is a complementary, independent post-action audit preview, not a claim that the concept is unique or superior. It follows the structured approval metadata and execution evidence rationale in [OWASP AI Agent Security](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html) and [OWASP Agentic Evidence](https://owasp.org/projects/agentic-evidence); it is not endorsed by OWASP and is not an assurance against the full threat model.

## Quick start

Python 3.11+; no third-party dependencies for the library/CLI. Install from a reviewed source checkout or local wheel:

```sh
python -m pip install .
permitledger examples/synthetic.jsonl
```

![Actual synthetic audit terminal transcript with five classifications](assets/terminal-demo.png)

[Raw captured transcript](assets/terminal-demo.txt) · [Reproduction details](docs/DEMO.md). The image is a terminal-style rendering of actual output, not a desktop or production screen recording.

The synthetic export contains one action in each classification below. Exit status **1 is expected** because it intentionally includes audit exceptions.

| Status | Meaning |
|---|---|
| consistent | One proposal, one approving decision and one observation align; no detected mismatch |
| refused | A denial is recorded, with no observed action or claim in this export |
| mismatch | At least one binding, ordering, expiry, duplicate or outcome inconsistency is recorded |
| missing_evidence | A required evidence event is absent; a claim cannot substitute for observation |
| indeterminate | Bound evidence exists but an observed or claimed outcome is indeterminate |

A `consistent` failed outcome is still a failure, not success. A `refused` action is not proof that nothing happened. Report fields distinguish observed and claimed outcomes.

CLI exit codes: 0 for only consistent/refused records; 1 when a mismatch, missing evidence or indeterminate outcome exists; 2 for invalid export or read error. Use `--format json` for a JSON array instead of JSONL, or `-` to read stdin. Use copied exports from authorized directories only.

## Library

```python
from permitledger import audit_text, AuditInputError

with open("examples/synthetic.jsonl", encoding="utf-8") as export:
    report = audit_text(export.read(), "jsonl")
print(report["status_counts"])
```

Library functions return plain Python dictionaries. `audit(records)` accepts already parsed event objects; `audit_text` parses strict duplicate-key-detecting JSON/JSONL. Neither reads files itself. Output includes a report schema version, counts and ordinal-only action summaries with fixed reason codes.

## Optional MCP integration

Install the optional SDK extra in a trusted environment:

```sh
python -m pip install ".[mcp]"
permitledger-mcp
```

The stdio server exposes exactly one read-only intent tool, `audit_events(events: str, input_format: "json" | "jsonl")`. Pass sanitized event text directly. The tool does not accept filenames, URLs, credentials, actions to execute or instructions. It does not access arbitrary filesystem paths or open network connections. MCP labels are metadata, not a security boundary; a host may send the provided data to a model or record its own logs. Configure a trusted host and use authorized data only.

Example local host config (choose the command location of your own isolated install):

```json
{"mcpServers":{"permitledger":{"command":"permitledger-mcp"}}}
```

## Evidence and limits

See [event schema](docs/EVENTS.md), [security policy](SECURITY.md), and [demo transcript](assets/terminal-demo.txt). Bounds: 1 MiB UTF-8 text; 1,000 nonempty events; contiguous sequence numbers; nondecreasing UTC seconds; exact schema; identifiers up to 96 ASCII characters. Claims, decisions and observations are distinct supplied record types, not independently authenticated sources.

Digest equality does not authenticate the source, approver, actor, policy, timestamps or actual action. PermitLedger does not compute action digests from raw executions, verify signatures, certify authorization, enforce policy or establish log completeness. Externally supplied log records can be forged or uniformly relabeled, and the underlying digest calculation must be consistent to be meaningful. It is not a forensic acquisition tool, validator of provider-specific logs, compliance certificate or enterprise SLA. Never treat a green count as permission to execute an action.

Current version: 0.1.0 preview. Local verification: Python 3.12.16 on Linux, 26/26 core and CLI tests passed (optional MCP test skipped without SDK); with MCP SDK 1.29.0 available in a separate installed-wheel environment, all 27 tests passed including a real stdio session. Provider/account access is not tested. Distribution is via GitHub release artifacts; no official package registry listing has been verified. MIT license. Implementation and tests used AI assistance.

**Verification checked 29 December 2026:** [4/4 CI jobs passed](https://github.com/harsh-h4x/PermitLedger/actions/runs/52415593001) for Linux and Windows Python 3.11/3.12 installed package checks. This records the tested revision, not a new production-readiness certification.
