"""Per-trace step budget enforcement for bounded MCP tool execution."""

import threading
from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass
from typing import ClassVar

from ast_mcp_guard.mcp.config import MCPConfigError, MCPGuardError, MCPGuardErrorCode


class StepBudgetExceededError(MCPGuardError):
    """Raised when a trace_id exceeds the hard maximum step budget."""


class InvalidTraceIdError(MCPGuardError):
    """Raised when trace_id is missing, empty, or contains unsafe characters."""


@dataclass(frozen=True, slots=True)
class StepBudgetStatus:
    """Immutable step consumption snapshot for a trace_id."""

    trace_id: str
    current_step: int
    max_steps: int
    remaining_steps: int


class StepLimiter:
    """Thread-safe bounded step limiter enforcing max_steps per trace_id."""

    DEFAULT_MAX_STEPS: ClassVar[int] = 5
    DEFAULT_MAX_TRACKED_TRACES: ClassVar[int] = 10_000
    MAX_TRACE_ID_LENGTH: ClassVar[int] = 128

    def __init__(
        self,
        max_steps: int = DEFAULT_MAX_STEPS,
        max_tracked_traces: int = DEFAULT_MAX_TRACKED_TRACES,
    ) -> None:
        """Initialize the step limiter with positive integer bounds."""
        if isinstance(max_steps, bool) or not isinstance(max_steps, int) or max_steps < 1:
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                "max_steps must be a positive integer",
                {"max_steps": max_steps},
            )
        if (
            isinstance(max_tracked_traces, bool)
            or not isinstance(max_tracked_traces, int)
            or max_tracked_traces < 1
        ):
            raise MCPConfigError(
                MCPGuardErrorCode.CONFIG_INVALID_VALUE,
                "max_tracked_traces must be a positive integer",
                {"max_tracked_traces": max_tracked_traces},
            )
        self._max_steps = max_steps
        self._max_tracked_traces = max_tracked_traces
        self._lock = threading.Lock()
        self._counts: OrderedDict[str, int] = OrderedDict()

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

    def record_step(self, trace_id: object) -> StepBudgetStatus:
        """Atomically verify and increment the step counter for trace_id."""
        normalized = self.validate_trace_id(trace_id)
        with self._lock:
            current = self._counts.get(normalized, 0)
            if current >= self._max_steps:
                self._counts.move_to_end(normalized)
                raise StepBudgetExceededError(
                    MCPGuardErrorCode.STEP_BUDGET_EXCEEDED,
                    (
                        f"Step budget exhausted for trace_id '{normalized}': "
                        f"max_steps={self._max_steps}"
                    ),
                    {
                        "trace_id": normalized,
                        "max_steps": self._max_steps,
                        "attempted_step": current + 1,
                    },
                )
            next_step = current + 1
            self._counts[normalized] = next_step
            self._counts.move_to_end(normalized)
            while len(self._counts) > self._max_tracked_traces:
                self._counts.popitem(last=False)
            return StepBudgetStatus(
                trace_id=normalized,
                current_step=next_step,
                max_steps=self._max_steps,
                remaining_steps=self._max_steps - next_step,
            )

    def get_step_count(self, trace_id: str) -> int:
        """Return the number of recorded steps for trace_id without mutating state."""
        normalized = self.validate_trace_id(trace_id)
        with self._lock:
            return self._counts.get(normalized, 0)
