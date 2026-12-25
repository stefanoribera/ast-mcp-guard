"""Per-principal, per-trace step budget enforcement for bounded MCP tool execution."""

import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import ClassVar

from ast_mcp_guard.mcp.auth import AuthenticatedPrincipal
from ast_mcp_guard.mcp.config import MCPConfigError, MCPGuardError, MCPGuardErrorCode


class StepBudgetExceededError(MCPGuardError):
    """Raised when a trace exceeds its step budget or no further trace can be tracked."""


class InvalidTraceIdError(MCPGuardError):
    """Raised when trace_id is missing, empty, or contains unsafe characters."""


@dataclass(frozen=True, slots=True)
class StepBudgetStatus:
    """Immutable step consumption snapshot for a trace_id."""

    trace_id: str
    current_step: int
    max_steps: int
    remaining_steps: int


@dataclass(slots=True)
class _TraceWindow:
    """Mutable step counter of one live trace within its fixed window."""

    expires_at: float
    steps: int = 0


class StepLimiter:
    """Thread-safe fixed-window step limiter per (tenant_id, subject, trace_id).

    A trace expires window_seconds after its first step; live traces are never evicted. When a
    new trace would exceed max_traces_per_principal or max_tracked_traces it is refused, so
    neither rotating trace_id nor filling the capacity resets a live counter.

    Counters live in the memory of one process: every worker or replica enforces its own
    budgets, and a restart clears them. The limiter only bounds agent loops. Settlement safety
    does not depend on it; the credit ledger settles each claim at most once on its own.
    """

    DEFAULT_MAX_STEPS: ClassVar[int] = 5
    DEFAULT_MAX_TRACKED_TRACES: ClassVar[int] = 100_000
    DEFAULT_MAX_TRACES_PER_PRINCIPAL: ClassVar[int] = 1_000
    DEFAULT_WINDOW_SECONDS: ClassVar[int] = 3_600
    MAX_TRACE_ID_LENGTH: ClassVar[int] = 128

    def __init__(
        self,
        max_steps: int = DEFAULT_MAX_STEPS,
        max_tracked_traces: int = DEFAULT_MAX_TRACKED_TRACES,
        *,
        max_traces_per_principal: int = DEFAULT_MAX_TRACES_PER_PRINCIPAL,
        window_seconds: int = DEFAULT_WINDOW_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Initialize the step limiter with positive integer bounds and a monotonic clock."""
        self._max_steps = self._require_positive_int(max_steps, "max_steps")
        self._max_tracked_traces = self._require_positive_int(
            max_tracked_traces, "max_tracked_traces"
        )
        self._max_traces_per_principal = self._require_positive_int(
            max_traces_per_principal, "max_traces_per_principal"
        )
        self._window_seconds = self._require_positive_int(window_seconds, "window_seconds")
        self._clock = clock
        self._lock = threading.Lock()
        # Ordered by first step, which is also expiry order because the window is constant.
        self._traces: OrderedDict[tuple[str, str, str], _TraceWindow] = OrderedDict()
        self._live_traces_by_principal: dict[tuple[str, str], int] = {}

    @staticmethod
    def _require_positive_int(value: object, field_name: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                f"{field_name} must be a positive integer",
                {field_name: value},
            )
        return value

    @property
    def max_steps(self) -> int:
        """Return the configured maximum step count per trace_id."""
        return self._max_steps

    @classmethod
    def validate_trace_id(cls, trace_id: object) -> str:
        """Validate that trace_id is a bounded visible ASCII identifier."""
        if not isinstance(trace_id, str):
            raise InvalidTraceIdError(
                MCPGuardErrorCode.INVALID_TRACE_ID,
                "trace_id must be a non-empty string",
                {"actual_type": type(trace_id).__name__},
            )
        if not trace_id or len(trace_id) > cls.MAX_TRACE_ID_LENGTH:
            raise InvalidTraceIdError(
                MCPGuardErrorCode.INVALID_TRACE_ID,
                f"trace_id length must be between 1 and {cls.MAX_TRACE_ID_LENGTH}",
            )
        if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in trace_id):
            raise InvalidTraceIdError(
                MCPGuardErrorCode.INVALID_TRACE_ID,
                "trace_id must contain only printable non-whitespace ASCII characters",
            )
        return trace_id

    @classmethod
    def extract_trace_id(
        cls,
        arguments: Mapping[str, object],
        meta: Mapping[str, object] | None = None,
    ) -> str:
        """Extract and validate trace_id from tool arguments or request _meta."""
        arg_trace = arguments.get("trace_id")
        meta_trace = meta.get("trace_id") if meta is not None else None
        if arg_trace is not None and meta_trace is not None and arg_trace != meta_trace:
            raise InvalidTraceIdError(
                MCPGuardErrorCode.INVALID_TRACE_ID,
                "Conflicting trace_id values in arguments and _meta",
            )
        raw_trace = arg_trace if arg_trace is not None else meta_trace
        if raw_trace is None:
            raise InvalidTraceIdError(
                MCPGuardErrorCode.INVALID_TRACE_ID,
                "Missing required trace_id in tool arguments or _meta",
            )
        return cls.validate_trace_id(raw_trace)

    def _purge_expired_locked(self, now: float) -> None:
        while self._traces:
            key, window = next(iter(self._traces.items()))
            if now < window.expires_at:
                return
            del self._traces[key]
            owner = key[:2]
            remaining = self._live_traces_by_principal[owner] - 1
            if remaining > 0:
                self._live_traces_by_principal[owner] = remaining
            else:
                del self._live_traces_by_principal[owner]

    def _open_trace_locked(self, key: tuple[str, str, str], now: float) -> _TraceWindow:
        owner = key[:2]
        owned = self._live_traces_by_principal.get(owner, 0)
        if owned >= self._max_traces_per_principal or len(self._traces) >= self._max_tracked_traces:
            # One message for both limits: it must not reveal whether other principals are busy.
            raise StepBudgetExceededError(
                MCPGuardErrorCode.STEP_BUDGET_EXCEEDED,
                "Step budget exhausted: no further trace_id can be started now",
            )
        window = _TraceWindow(expires_at=now + self._window_seconds)
        self._traces[key] = window
        self._live_traces_by_principal[owner] = owned + 1
        return window

    def record_step(self, principal: AuthenticatedPrincipal, trace_id: object) -> StepBudgetStatus:
        """Atomically verify and increment the principal's step counter for trace_id."""
        normalized = self.validate_trace_id(trace_id)
        key = (principal.tenant_id, principal.subject, normalized)
        with self._lock:
            now = self._clock()
            self._purge_expired_locked(now)
            window = self._traces.get(key)
            if window is None:
                window = self._open_trace_locked(key, now)
            if window.steps >= self._max_steps:
                raise StepBudgetExceededError(
                    MCPGuardErrorCode.STEP_BUDGET_EXCEEDED,
                    f"Step budget exhausted for this trace_id: max_steps={self._max_steps}",
                    {
                        "max_steps": self._max_steps,
                        "attempted_step": window.steps + 1,
                    },
                )
            window.steps += 1
            return StepBudgetStatus(
                trace_id=normalized,
                current_step=window.steps,
                max_steps=self._max_steps,
                remaining_steps=self._max_steps - window.steps,
            )

    def get_step_count(self, principal: AuthenticatedPrincipal, trace_id: str) -> int:
        """Return the principal's live step count for trace_id without mutating state."""
        normalized = self.validate_trace_id(trace_id)
        with self._lock:
            window = self._traces.get((principal.tenant_id, principal.subject, normalized))
            if window is None or self._clock() >= window.expires_at:
                return 0
            return window.steps
