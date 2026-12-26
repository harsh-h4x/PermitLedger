"""CLI for a caller-selected sanitized export; no environment or host discovery."""
import argparse
import json
import os
import stat
import sys
from pathlib import Path

from .core import MAX_BYTES, AuditInputError, audit_text
from . import __version__


def main() -> int:
    parser = argparse.ArgumentParser(description="Offline audit of explicitly supplied sanitized approval events")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("path", help="Regular local JSON/JSONL export, or - for stdin")
    parser.add_argument("--format", choices=("json", "jsonl"), default="jsonl")
    args = parser.parse_args()
    try:
        if args.path == "-":
            data = sys.stdin.buffer.read(MAX_BYTES + 1)
        else:
            path = Path(args.path)
            if not path.is_file():
                raise AuditInputError("expected_regular_local_file")
            flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
            fd = os.open(path, flags)
            with os.fdopen(fd, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise AuditInputError("expected_regular_local_file")
                data = stream.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise AuditInputError("input_too_large")
        report = audit_text(data.decode("utf-8"), args.format)
    except UnicodeError:
        print(json.dumps({"error": "invalid_utf8", "event_ordinal": None}), file=sys.stderr)
        return 2
    except OSError:
        print(json.dumps({"error": "input_unavailable", "event_ordinal": None}), file=sys.stderr)
        return 2
    except AuditInputError as exc:
        print(json.dumps(exc.as_dict(), sort_keys=True), file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True, indent=2))
    return int(any(report["status_counts"][name] for name in ("mismatch", "missing_evidence", "indeterminate")))


if __name__ == "__main__":
    raise SystemExit(main())
