"""Unit tests for the per-principal fixed-window StepLimiter."""

from concurrent.futures import ThreadPoolExecutor

import pytest

from ast_mcp_guard.mcp import (
    AuthenticatedPrincipal,
    MCPConfigError,
    MCPGuardErrorCode,
    StepBudgetExceededError,
    StepLimiter,
)


def _principal(subject: str = "agent-1", tenant_id: str = "tenant-alpha") -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(
        subject=subject,
        client_id=f"client-{subject}",
        tenant_id=tenant_id,
        scopes=("sla:evaluate",),
    )


class _Clock:
    """Manually advanced monotonic clock."""

    def __init__(self) -> None:
        self.now = 1_000.0

    def __call__(self) -> float:
        return self.now


def test_budget_is_keyed_on_tenant_subject_and_trace() -> None:
    """Verify principals sharing a trace_id, or only a subject or tenant, never share a budget."""
    limiter = StepLimiter(max_steps=2)
    victim = _principal()
    for other in (_principal(tenant_id="tenant-beta"), _principal(subject="agent-2")):
        limiter.record_step(other, "shared-trace")
        limiter.record_step(other, "shared-trace")
        with pytest.raises(StepBudgetExceededError):
            limiter.record_step(other, "shared-trace")
    assert limiter.get_step_count(victim, "shared-trace") == 0
    assert limiter.record_step(victim, "shared-trace").current_step == 1
    assert limiter.record_step(victim, "other-trace").current_step == 1

    with pytest.raises(TypeError):
        limiter.record_step("shared-trace")  # type: ignore[call-arg, arg-type]
    with pytest.raises(TypeError):
        limiter.get_step_count("shared-trace")  # type: ignore[call-arg, arg-type]


def test_filling_global_capacity_never_resets_or_blocks_a_live_trace() -> None:
    """Verify a full limiter refuses new traces only and keeps every live counter."""
    limiter = StepLimiter(max_steps=3, max_tracked_traces=3)
    victim, flooder = _principal(), _principal(subject="agent-flood")
    limiter.record_step(victim, "victim-trace")
    limiter.record_step(victim, "victim-trace")
    limiter.record_step(flooder, "junk-0")
    limiter.record_step(flooder, "junk-1")
    for index in range(2, 50):
        with pytest.raises(StepBudgetExceededError) as full_exc:
            limiter.record_step(flooder, f"junk-{index}")
        assert full_exc.value.code == MCPGuardErrorCode.STEP_BUDGET_EXCEEDED
        assert limiter.get_step_count(flooder, f"junk-{index}") == 0

    assert limiter.get_step_count(victim, "victim-trace") == 2
    assert limiter.record_step(victim, "victim-trace").remaining_steps == 0
    with pytest.raises(StepBudgetExceededError):
        limiter.record_step(victim, "victim-trace")


def test_principal_trace_limit_bounds_rotation_without_affecting_others() -> None:
    """Verify rotating trace_id hits the principal's own limit and nobody else's."""
    limiter = StepLimiter(max_steps=2, max_traces_per_principal=2)
    rotating, neighbour = _principal(), _principal(tenant_id="tenant-beta")
    limiter.record_step(rotating, "t1")
    limiter.record_step(rotating, "t2")
    with pytest.raises(StepBudgetExceededError) as own_exc:
        limiter.record_step(rotating, "t3")
    assert limiter.record_step(rotating, "t1").current_step == 2
    for trace_id in ("t1", "t2"):
        assert limiter.record_step(neighbour, trace_id).current_step == 1

    # The answer is the same whichever limit was hit, and it does not echo the trace_id.
    crowded = StepLimiter(max_tracked_traces=1)
    crowded.record_step(neighbour, "t1")
    with pytest.raises(StepBudgetExceededError) as global_exc:
        crowded.record_step(rotating, "t3")
    assert own_exc.value.message == global_exc.value.message
    assert own_exc.value.details == global_exc.value.details == {}
    assert "t3" not in own_exc.value.message


def test_window_is_fixed_from_the_first_step_and_expired_traces_are_purged() -> None:
    """Verify later steps do not extend the window and expiry frees budget and capacity."""
    clock = _Clock()
    limiter = StepLimiter(
        max_steps=2,
        max_tracked_traces=2,
        max_traces_per_principal=2,
        window_seconds=60,
        clock=clock,
    )
    agent = _principal()
    limiter.record_step(agent, "secret-trace")
    clock.now += 30
    limiter.record_step(agent, "later-trace")
    limiter.record_step(agent, "secret-trace")
    clock.now += 29.9
    with pytest.raises(StepBudgetExceededError) as exhausted_exc:
        limiter.record_step(agent, "secret-trace")
    assert "secret-trace" not in exhausted_exc.value.message
    assert exhausted_exc.value.details == {"max_steps": 2, "attempted_step": 3}
    with pytest.raises(StepBudgetExceededError):
        limiter.record_step(agent, "new-trace")

    # 60 seconds after its first step the first trace is gone; the second is still live.
    clock.now += 0.1
    assert limiter.get_step_count(agent, "secret-trace") == 0
    assert limiter.record_step(agent, "secret-trace").current_step == 1
    assert limiter.get_step_count(agent, "later-trace") == 1
    with pytest.raises(StepBudgetExceededError):
        limiter.record_step(agent, "new-trace")

    clock.now += 3_600
    limiter.record_step(agent, "new-trace")
    assert len(limiter._traces) == 1
    assert limiter._live_traces_by_principal == {("tenant-alpha", "agent-1"): 1}


def test_concurrent_steps_never_exceed_the_budget_and_bounds_are_validated() -> None:
    """Verify the counter is atomic across threads and constructor bounds fail closed."""
    limiter = StepLimiter(max_steps=5)
    agent = _principal()

    def _attempt(_index: int) -> bool:
        try:
            limiter.record_step(agent, "race")
        except StepBudgetExceededError:
            return False
        return True

    with ThreadPoolExecutor(max_workers=8) as pool:
        assert sum(pool.map(_attempt, range(40))) == 5
    assert limiter.max_steps == 5

    for name in ("max_steps", "max_tracked_traces", "max_traces_per_principal", "window_seconds"):
        for bad_value in (0, -1, True, 1.5):
            with pytest.raises(MCPConfigError) as config_exc:
                StepLimiter(**{name: bad_value})  # type: ignore[arg-type]
            assert config_exc.value.code == MCPGuardErrorCode.CONFIG_INVALID_VALUE
