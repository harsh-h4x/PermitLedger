"""Bounded parsing and deterministic post-action evidence reconciliation."""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any

MAX_BYTES = 1_048_576
MAX_EVENTS = 1000
IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,95}", re.ASCII)
DIGEST = re.compile(r"[0-9a-f]{64}", re.ASCII)
STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", re.ASCII)
CONTEXT = ("actor", "session", "destination", "tool", "policy_version", "action_digest")
COMMON = {"schema", "event_id", "action_id", "seq", "timestamp", "kind", *CONTEXT}
OUTCOMES = ("completed", "failed", "indeterminate")
STATUSES = ("consistent", "refused", "mismatch", "missing_evidence", "indeterminate")
_EXTRA = {"proposal": set(), "decision": {"decision", "decider"}, "observation": {"observed_outcome"}, "claim": {"claimed_outcome"}}


class AuditInputError(ValueError):
    """Safe input failure: fixed code and optional ordinal, no input values."""
    def __init__(self, code: str, ordinal: int | None = None):
        self.code = code
        self.ordinal = ordinal
        super().__init__(code)

    def as_dict(self) -> dict[str, Any]:
        return {"error": self.code, "event_ordinal": self.ordinal}


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise AuditInputError("duplicate_json_key")
        result[key] = value
    return result


def _reject_constant(_: str) -> None:
    raise AuditInputError("nonfinite_json_number")


def _decode(text: str) -> Any:
    try:
        return json.loads(text, object_pairs_hook=_object, parse_constant=_reject_constant)
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        if isinstance(exc, AuditInputError):
            raise
        raise AuditInputError("invalid_json") from None


def audit_text(text: str, input_format: str = "jsonl") -> dict[str, Any]:
    """Parse a bounded caller-supplied string; no file or network access."""
    if not isinstance(text, str) or len(text) > MAX_BYTES:
        raise AuditInputError("input_too_large_or_not_text")
    try:
        if len(text.encode("utf-8")) > MAX_BYTES:
            raise AuditInputError("input_too_large_or_not_text")
    except UnicodeEncodeError:
        raise AuditInputError("invalid_utf8") from None
    if input_format == "json":
        records = _decode(text)
    elif input_format == "jsonl":
        records = []
        for line in text.split("\n"):
            if not line.strip():
                continue
            if len(records) >= MAX_EVENTS:
                raise AuditInputError("too_many_events")
            try:
                records.append(_decode(line))
            except AuditInputError as exc:
                raise AuditInputError(exc.code, len(records) + 1) from None
    else:
        raise AuditInputError("unknown_format")
    return audit(records)


def _timestamp(value: Any, ordinal: int) -> datetime:
    if not isinstance(value, str) or not STAMP.fullmatch(value):
        raise AuditInputError("invalid_timestamp", ordinal)
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise AuditInputError("invalid_timestamp", ordinal) from None


def _id(value: Any, ordinal: int) -> None:
    if not isinstance(value, str) or not IDENT.fullmatch(value):
        raise AuditInputError("invalid_identifier", ordinal)


def _validate(records: Any) -> list[dict[str, Any]]:
    if not isinstance(records, list):
        raise AuditInputError("expected_event_array")
    if not records:
        raise AuditInputError("empty_event_array")
    if len(records) > MAX_EVENTS:
        raise AuditInputError("too_many_events")
    checked = []
    prior = None
    for ordinal, record in enumerate(records, 1):
        if not isinstance(record, dict):
            raise AuditInputError("expected_event_object", ordinal)
        kind = record.get("kind")
        if not isinstance(kind, str) or kind not in _EXTRA:
            raise AuditInputError("unknown_event_kind", ordinal)
        required = COMMON | _EXTRA[kind]
        if kind == "decision" and record.get("decision") == "approve":
            required = required | {"expires_at"}
        if set(record) != required:
            raise AuditInputError("unexpected_or_missing_fields", ordinal)
        if type(record["schema"]) is not int or record["schema"] != 1:
            raise AuditInputError("unsupported_schema", ordinal)
        if type(record["seq"]) is not int or record["seq"] != ordinal:
            raise AuditInputError("noncontiguous_sequence", ordinal)
        for field in ("event_id", "action_id", *CONTEXT[:-1]):
            _id(record[field], ordinal)
        digest = record["action_digest"]
        if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
            raise AuditInputError("invalid_digest", ordinal)
        stamp = _timestamp(record["timestamp"], ordinal)
        if prior is not None and stamp < prior:
            raise AuditInputError("timestamp_reversal", ordinal)
        prior = stamp
        if kind == "decision":
            _id(record["decider"], ordinal)
            if record["decision"] not in ("approve", "deny"):
                raise AuditInputError("invalid_decision", ordinal)
            if record["decision"] == "approve":
                _timestamp(record["expires_at"], ordinal)
        if kind == "observation" and record["observed_outcome"] not in OUTCOMES:
            raise AuditInputError("invalid_observed_outcome", ordinal)
        if kind == "claim" and record["claimed_outcome"] not in OUTCOMES:
            raise AuditInputError("invalid_claimed_outcome", ordinal)
        checked.append(record)
    return checked


def audit(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Reconcile records; output contains only fixed codes, counts and ordinals."""
    events = _validate(records)
    by_action: dict[str, list[dict[str, Any]]] = defaultdict(list)
    id_counts = Counter(record["event_id"] for record in events)
    for record in events:
        by_action[record["action_id"]].append(record)
    statuses = Counter({key: 0 for key in STATUSES})
    observed = Counter({key: 0 for key in (*OUTCOMES, "missing", "ambiguous")})
    claimed = Counter({key: 0 for key in (*OUTCOMES, "missing", "ambiguous")})
    reason_counts: Counter[str] = Counter()
    rows: list[dict[str, Any]] = []
    for group in by_action.values():
        buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for record in group:
            buckets[record["kind"]].append(record)
        problems: set[str] = set()
        missing: set[str] = set()
        notes: set[str] = set()
        if any(id_counts[record["event_id"]] > 1 for record in group):
            problems.add("duplicate_event_id")
        for kind in _EXTRA:
            if len(buckets[kind]) > 1:
                problems.add(f"multiple_{kind}_records")
        def one(kind: str) -> dict[str, Any] | None:
            return buckets[kind][0] if len(buckets[kind]) == 1 else None
        p, d, o, c = (one(k) for k in ("proposal", "decision", "observation", "claim"))
        if not buckets["proposal"]:
            missing.add("missing_proposal")
        if not buckets["decision"]:
            missing.add("missing_decision")
        if p is not None:
            for record in group:
                if record is p:
                    continue
                if record["seq"] < p["seq"]:
                    problems.add("record_precedes_proposal")
                for field in CONTEXT:
                    if record[field] != p[field]:
                        problems.add(f"binding_mismatch_{field}")
        if d is not None:
            if d["decision"] == "approve":
                if d["expires_at"] <= d["timestamp"]:
                    problems.add("invalid_approval_expiry")
                if o is not None:
                    if o["seq"] <= d["seq"]:
                        problems.add("observation_precedes_decision")
                    if o["timestamp"] >= d["expires_at"]:
                        problems.add("observation_at_or_after_expiry")
            elif buckets["observation"]:
                problems.add("observation_with_denial")
        if not buckets["observation"]:
            if d is not None and d["decision"] == "deny" and not buckets["claim"]:
                notes.add("refusal_recorded_no_observation")
            else:
                missing.add("missing_observation")
                if buckets["claim"]:
                    notes.add("claim_without_observation")
        o_label = o["observed_outcome"] if o is not None else ("ambiguous" if buckets["observation"] else "missing")
        c_label = c["claimed_outcome"] if c is not None else ("ambiguous" if buckets["claim"] else "missing")
        if o is not None and c is not None:
            if o_label != "indeterminate" and c_label != "indeterminate" and o_label != c_label:
                problems.add("claim_observation_conflict")
            elif o_label == "indeterminate" or c_label == "indeterminate":
                notes.add("claim_or_observation_indeterminate")
        if o_label == "indeterminate":
            notes.add("observed_outcome_indeterminate")
        if problems:
            status = "mismatch"
        elif missing:
            status = "missing_evidence"
        elif d is not None and d["decision"] == "deny":
            status = "refused"
        elif o_label == "indeterminate" or c_label == "indeterminate":
            status = "indeterminate"
        else:
            status = "consistent"
        reasons = sorted(problems | missing | notes)
        statuses[status] += 1
        observed[o_label] += 1
        claimed[c_label] += 1
        reason_counts.update(reasons)
        rows.append({
            "action_ordinal": len(rows) + 1,
            "first_event_ordinal": group[0]["seq"],
            "status": status,
            "observed_outcome": o_label,
            "claimed_outcome": c_label,
            "reasons": reasons,
        })
    return {
        "report_schema": 1,
        "scope": "supplied_log_consistency_only",
        "event_count": len(events),
        "action_count": len(rows),
        "status_counts": dict(statuses),
        "observed_outcome_counts": dict(observed),
        "claimed_outcome_counts": dict(claimed),
        "reason_counts": dict(sorted(reason_counts.items())),
        "actions": rows,
    }
