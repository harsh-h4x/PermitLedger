import copy
import hashlib
import json
import unittest

from permitledger import AuditInputError, audit, audit_text


def digest(label):
    return hashlib.sha256(label.encode()).hexdigest()


def event(kind, seq, action="action-a", **changes):
    record = dict(schema=1, event_id=f"event-{seq}", action_id=action, seq=seq,
                  timestamp=f"2026-12-26T10:00:{seq:02d}Z", kind=kind,
                  actor="actor-fictional", session="session-fictional",
                  destination="destination-fictional", tool="tool-fictional",
                  policy_version="policy-1", action_digest=digest("synthetic document summary"))
    if kind == "decision":
        record.update(decision="approve", decider="reviewer-fictional",
                      expires_at="2026-12-26T10:01:00Z")
    if kind == "observation":
        record["observed_outcome"] = "completed"
    if kind == "claim":
        record["claimed_outcome"] = "completed"
    record.update(changes)
    if kind == "decision" and record["decision"] == "deny":
        record.pop("expires_at", None)
    return record


def valid():
    return [event("proposal", 1), event("decision", 2), event("observation", 3), event("claim", 4)]


class AuditTests(unittest.TestCase):
    def result(self, records, status, reason=None):
        report = audit(records)
        self.assertEqual(report["actions"][0]["status"], status)
        if reason:
            self.assertIn(reason, report["actions"][0]["reasons"])
        return report

    def invalid(self, records, code):
        with self.assertRaises(AuditInputError) as exc:
            audit(records)
        self.assertEqual(exc.exception.code, code)

    def test_consistent_completed(self):
        result = self.result(valid(), "consistent")
        self.assertEqual(result["observed_outcome_counts"]["completed"], 1)
        self.assertEqual(result["claimed_outcome_counts"]["completed"], 1)

    def test_failed_is_not_success(self):
        records = valid()[:3]
        records[2]["observed_outcome"] = "failed"
        result = self.result(records, "consistent")
        self.assertEqual(result["observed_outcome_counts"]["failed"], 1)
        self.assertEqual(result["claimed_outcome_counts"]["missing"], 1)

    def test_denied_without_observation(self):
        self.result([event("proposal", 1), event("decision", 2, decision="deny")],
                    "refused", "refusal_recorded_no_observation")

    def test_observation_after_denial(self):
        self.result([event("proposal", 1), event("decision", 2, decision="deny"), event("observation", 3)],
                    "mismatch", "observation_with_denial")

    def test_digest_mismatch(self):
        records = valid()
        records[2]["action_digest"] = digest("different synthetic document")
        self.result(records, "mismatch", "binding_mismatch_action_digest")

    def test_each_scope_field(self):
        for field in ("actor", "session", "destination", "tool", "policy_version"):
            with self.subTest(field=field):
                records = valid()
                records[1][field] = "different"
                self.result(records, "mismatch", f"binding_mismatch_{field}")

    def test_expiry_exclusive_boundary(self):
        records = valid()[:3]
        records[2]["timestamp"] = records[1]["expires_at"]
        self.result(records, "mismatch", "observation_at_or_after_expiry")

    def test_invalid_expiry(self):
        records = valid()[:2]
        records[1]["expires_at"] = records[1]["timestamp"]
        self.result(records, "mismatch", "invalid_approval_expiry")

    def test_missing_decision(self):
        self.result([event("proposal", 1), event("observation", 2)], "missing_evidence", "missing_decision")

    def test_missing_proposal(self):
        self.result([event("decision", 1), event("observation", 2)], "missing_evidence", "missing_proposal")

    def test_claim_is_not_observation(self):
        report = self.result([event("proposal", 1), event("decision", 2), event("claim", 3)],
                             "missing_evidence", "claim_without_observation")
        self.assertEqual(report["observed_outcome_counts"]["missing"], 1)

    def test_claim_conflict(self):
        records = valid()
        records[2]["observed_outcome"] = "failed"
        self.result(records, "mismatch", "claim_observation_conflict")

    def test_indeterminate(self):
        records = valid()
        records[2]["observed_outcome"] = "indeterminate"
        self.result(records, "indeterminate", "observed_outcome_indeterminate")

    def test_observation_before_decision(self):
        self.result([event("proposal", 1), event("observation", 2), event("decision", 3)],
                    "mismatch", "observation_precedes_decision")

    def test_record_before_proposal(self):
        self.result([event("decision", 1), event("proposal", 2), event("observation", 3)],
                    "mismatch", "record_precedes_proposal")

    def test_duplicate_event_ids_across_groups(self):
        records = [event("proposal", 1), event("proposal", 2, action="b", event_id="event-1")]
        report = audit(records)
        self.assertEqual(report["status_counts"]["mismatch"], 2)
        self.assertEqual(report["reason_counts"]["duplicate_event_id"], 2)

    def test_multi_observation(self):
        records = valid()[:3] + [event("observation", 4)]
        report = self.result(records, "mismatch", "multiple_observation_records")
        self.assertEqual(report["observed_outcome_counts"]["ambiguous"], 1)

    def test_multi_decision(self):
        records = [event("proposal", 1), event("decision", 2), event("decision", 3), event("observation", 4)]
        self.result(records, "mismatch", "multiple_decision_records")

    def test_validation_sequence_and_timestamp(self):
        records = valid()
        records[2]["seq"] = 2
        self.invalid(records, "noncontiguous_sequence")
        records = valid()
        records[2]["timestamp"] = records[0]["timestamp"]
        self.invalid(records, "timestamp_reversal")

    def test_validation_shape_and_digest(self):
        records = valid(); records[0]["secret"] = "fictional"
        self.invalid(records, "unexpected_or_missing_fields")
        records = valid(); records[0]["action_digest"] = "xyz"
        self.invalid(records, "invalid_digest")
        records = valid(); records[0]["schema"] = True
        self.invalid(records, "unsupported_schema")
        records = valid(); records[0]["timestamp"] = "2026-02-31T00:00:00Z"
        self.invalid(records, "invalid_timestamp")

    def test_jsonl_json_and_privacy(self):
        records = valid()
        before = copy.deepcopy(records)
        result = audit_text("\n".join(json.dumps(x) for x in records))
        self.assertEqual(result, audit_text(json.dumps(records), "json"))
        self.assertEqual(result, audit(records))
        self.assertEqual(records, before)
        encoded = json.dumps(result)
        for value in ("action-a", "event-1", "actor-fictional", "reviewer-fictional", records[0]["action_digest"]):
            self.assertNotIn(value, encoded)

    def test_json_duplicate_keys(self):
        with self.assertRaises(AuditInputError) as exc:
            audit_text('{"schema":1,"schema":1}')
        self.assertEqual(exc.exception.code, "duplicate_json_key")

    def test_bounds_and_invalid_shape(self):
        for text in ("[" * 2000, "x" * (1_048_576 + 1), "[]"):
            with self.assertRaises(AuditInputError):
                audit_text(text, "json")
        self.invalid([{}] * 1001, "too_many_events")


if __name__ == "__main__":
    unittest.main()
