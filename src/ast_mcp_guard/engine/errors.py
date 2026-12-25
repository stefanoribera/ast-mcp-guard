"""Fail-closed exception hierarchy and structured error codes for the guard engine."""

from collections.abc import Mapping
from enum import StrEnum


class EngineErrorCode(StrEnum):
    """Canonical machine-readable error codes emitted by the guard engine."""

    AST_INVALID_NODE = "AST_INVALID_NODE"
    AST_MAX_DEPTH_EXCEEDED = "AST_MAX_DEPTH_EXCEEDED"
    AST_UNKNOWN_OPERATOR = "AST_UNKNOWN_OPERATOR"
    AST_TYPE_MISMATCH = "AST_TYPE_MISMATCH"
    AST_BOOL_INT_MIXED_COMPARISON = "AST_BOOL_INT_MIXED_COMPARISON"
    AST_MISSING_CONTEXT_VAR = "AST_MISSING_CONTEXT_VAR"
    NUMERIC_FLOAT_FORBIDDEN = "NUMERIC_FLOAT_FORBIDDEN"
    NUMERIC_INVALID_DECIMAL = "NUMERIC_INVALID_DECIMAL"
    NUMERIC_DIVISION_BY_ZERO = "NUMERIC_DIVISION_BY_ZERO"
    NUMERIC_NEGATIVE_OR_OUT_OF_RANGE = "NUMERIC_NEGATIVE_OR_OUT_OF_RANGE"
    NUMERIC_CLAIM_MISMATCH = "NUMERIC_CLAIM_MISMATCH"
    POLICY_LOAD_ERROR = "POLICY_LOAD_ERROR"
    POLICY_VALIDATION_ERROR = "POLICY_VALIDATION_ERROR"
    POLICY_NOT_FOUND = "POLICY_NOT_FOUND"
    FACTS_LOAD_ERROR = "FACTS_LOAD_ERROR"
    FACTS_VALIDATION_ERROR = "FACTS_VALIDATION_ERROR"
    LEDGER_LOAD_ERROR = "LEDGER_LOAD_ERROR"
    LEDGER_SETTLEMENT_ERROR = "LEDGER_SETTLEMENT_ERROR"
    LEDGER_VALIDATION_ERROR = "LEDGER_VALIDATION_ERROR"
    LEDGER_STALE_TOTAL = "LEDGER_STALE_TOTAL"
    APPROVAL_LOAD_ERROR = "APPROVAL_LOAD_ERROR"
    APPROVAL_STORE_ERROR = "APPROVAL_STORE_ERROR"
    APPROVAL_VALIDATION_ERROR = "APPROVAL_VALIDATION_ERROR"


class GuardEngineError(Exception):
    """Base exception for all deterministic guard engine failures."""

    def __init__(
        self,
        code: EngineErrorCode,
        message: str,
        details: Mapping[str, object] | None = None,
    ) -> None:
        """Initialize the error with a structured code, message, and optional details."""
        self.code = code
        self.message = message
        self.details: dict[str, object] = dict(details) if details is not None else {}
        super().__init__(f"[{code}] {message}")


class ASTEvaluationError(GuardEngineError):
    """Base exception for AST validation and evaluation errors."""


class ASTDepthLimitError(ASTEvaluationError):
    """Raised when an AST exceeds the configured maximum recursion depth."""


class ASTTypeSecurityError(ASTEvaluationError):
    """Raised on unsafe type coercion, mixed bool/int, or incompatible comparisons."""


class ASTContextResolutionError(ASTEvaluationError):
    """Raised when a required context variable path cannot be resolved."""


class ASTMalformedNodeError(ASTEvaluationError):
    """Raised when an AST node violates structural or operator requirements."""


class NumericVerificationError(GuardEngineError):
    """Raised on invalid Decimal inputs, floats, division by zero, or claim mismatches."""


class PolicyStoreError(GuardEngineError):
    """Raised when loading, validating, or looking up a policy fails."""


class FactsProviderError(GuardEngineError):
    """Raised when loading or validating system-of-record facts fails."""


class CreditLedgerError(GuardEngineError):
    """Raised when reading, validating, or settling SLA credits in CreditLedger fails."""


class ApprovalRepositoryError(GuardEngineError):
    """Raised when reading, storing, or transitioning approval records fails."""
