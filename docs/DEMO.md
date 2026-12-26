# Verified synthetic command-line demonstration

The terminal image is a rendering of actual command output captured with Python 3.12.16 on Linux. The fictional export contains 15 events across five logical actions. It is not recorded GUI footage, production evidence or live activity. One action falls into each status. The report intentionally exits with 1.

The demo uses the installed wheel in a separate environment with no third-party runtime dependencies. From an installed checkout:

```sh
python --version
permitledger --version
permitledger examples/synthetic.jsonl > report.json
# Capture the exit code (expected 1) before the next command.
python - <<'PY'
import json
r=json.load(open("report.json"))
print("events:",r["event_count"],"| actions:",r["action_count"])
for key,value in sorted(r["status_counts"].items()):
    print(f"  {key:18} {value}")
print("reason codes:")
for key,value in sorted(r["reason_counts"].items()):
    print(f"  {key}: {value}")
PY
```

The terminal screenshot abbreviates the report-summary command for fit and selects the final unit-test result lines from a separate installed-wheel environment. Unit tests: 26 passed, 1 optional test skipped in a clean no-dependency installation; 27 passed with existing MCP SDK 1.29.0 available in an isolated installed-wheel environment, including real stdio initialization, tool discovery, audit output and malformed-input handling. The MCP stack emitted a nonfatal Pydantic settings `IncompleteFieldDefinitionWarning` during that test; it completed successfully, not a guarantee of compatibility with all SDK versions. No provider, account, network tool, or execution endpoint was used. The fixture's original SHA-256 remained `b2bc9655145314447127dd5ef6f61a31796ba6931410a0a2bfb82f04eed15631` before and after audit.

Repeat tests with an installed package and, optionally, SDK available:

```sh
python -m unittest discover -s tests -v
```
