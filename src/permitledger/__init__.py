"""Read-only audit of explicitly supplied, sanitized agent-action evidence."""
from .core import AuditInputError, audit, audit_text

__all__ = ["AuditInputError", "audit", "audit_text"]
__version__ = "0.1.0"
