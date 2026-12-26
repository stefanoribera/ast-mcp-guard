"""Unit and security tests for ASTInterpreter and static module hygiene."""

import ast
from decimal import Decimal, localcontext
from pathlib import Path

import pytest

from ast_mcp_guard.engine.ast_interpreter import (
    ArithOperator,
    ASTInterpreter,
    ASTNodeType,
    BoolOperator,
    CompareOperator,
)
from ast_mcp_guard.engine.errors import (
    ASTContextResolutionError,
    ASTDepthLimitError,
    ASTMalformedNodeError,
    ASTTypeSecurityError,
    EngineErrorCode,
    NumericVerificationError,
)
from ast_mcp_guard.engine.policy_store import (
    PolicyDecisionOutcome,
    PolicyEvaluationDecision,
    PolicyStore,
)
from ast_mcp_guard.facts import OutageCause


def _lit(value: object) -> dict[str, object]:
    return {"type": ASTNodeType.LITERAL, "value": value}


def _dec(value: str) -> dict[str, object]:
    return {"type": ASTNodeType.DECIMAL, "value": value}


def _var(path: str) -> dict[str, object]:
    return {"type": ASTNodeType.VAR, "path": path}


def test_src_zero_column_zero_state_and_forbidden_calls() -> None:
    """Verify every source module under src/ obeys zero column-0 state and static hygiene."""
    src_root = Path(__file__).resolve().parents[1] / "src"
    py_files = sorted(src_root.rglob("*.py"))
    assert py_files

    forbidden_calls = {"eval", "exec"}
    forbidden_attrs = {("pickle", "loads"), ("pickle", "load"), ("yaml", "unsafe_load")}

    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for idx, stmt in enumerate(tree.body):
            is_docstring = (
                idx == 0
                and isinstance(stmt, ast.Expr)
                and isinstance(stmt.value, ast.Constant)
                and isinstance(stmt.value.value, str)
            )
            is_main_guard = (
                isinstance(stmt, ast.If)
                and isinstance(stmt.test, ast.Compare)
                and isinstance(stmt.test.left, ast.Name)
                and stmt.test.left.id == "__name__"
            )
            allowed = isinstance(
                stmt,
                (ast.Import, ast.ImportFrom, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef),
            )
            assert is_docstring or is_main_guard or allowed, (
                f"Disallowed top-level statement in {py_file}: {ast.dump(stmt)}"
            )

        for node in ast.walk(tree):
            assert not isinstance(node, ast.Assert), f"Forbidden assert in {py_file}"
            if isinstance(node, ast.ExceptHandler):
                assert node.type is not None, f"Forbidden bare except in {py_file}"
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    assert node.func.id not in forbidden_calls
                if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    assert (node.func.value.id, node.func.attr) not in forbidden_attrs


def test_literals_decimals_and_lists() -> None:
    """Verify literal, decimal, and list node evaluation and float rejection."""
    interp = ASTInterpreter()
    assert interp.evaluate(_lit("active"), {}) == "active"
    assert interp.evaluate(_lit(30), {}) == 30
    assert interp.evaluate(_lit(True), {}) is True
    assert interp.evaluate(_lit(None), {}) is None
    assert interp.evaluate(_dec("99.95"), {}) == Decimal("99.95")
    assert interp.evaluate(
        {"type": ASTNodeType.LIST, "items": [_lit("a"), _dec("10.00")]},
        {},
    ) == ["a", Decimal("10.00")]

    with pytest.raises(NumericVerificationError) as exc_info:
        interp.evaluate(_lit(99.95), {})
    assert exc_info.value.code == EngineErrorCode.NUMERIC_FLOAT_FORBIDDEN

    with pytest.raises(ASTMalformedNodeError) as bad_list_exc:
        interp.validate_ast({"type": ASTNodeType.LIST, "items": "not-a-list"})
    assert bad_list_exc.value.code == EngineErrorCode.AST_INVALID_NODE


@pytest.mark.parametrize(
    ("bad_value", "expected_code"),
    [
        (12.34, EngineErrorCode.NUMERIC_FLOAT_FORBIDDEN),
        (True, EngineErrorCode.NUMERIC_INVALID_DECIMAL),
        (100, EngineErrorCode.NUMERIC_INVALID_DECIMAL),
        ("NaN", EngineErrorCode.NUMERIC_INVALID_DECIMAL),
        ("Infinity", EngineErrorCode.NUMERIC_INVALID_DECIMAL),
        ("-Infinity", EngineErrorCode.NUMERIC_INVALID_DECIMAL),
        ("not-a-number", EngineErrorCode.NUMERIC_INVALID_DECIMAL),
        ("", EngineErrorCode.NUMERIC_INVALID_DECIMAL),
        (" 1.00", EngineErrorCode.NUMERIC_INVALID_DECIMAL),
        ("1_000", EngineErrorCode.NUMERIC_INVALID_DECIMAL),
        ("1e3", EngineErrorCode.NUMERIC_INVALID_DECIMAL),
        ("+1", EngineErrorCode.NUMERIC_INVALID_DECIMAL),
        ("01", EngineErrorCode.NUMERIC_INVALID_DECIMAL),
        ("\u0661", EngineErrorCode.NUMERIC_INVALID_DECIMAL),
        ("1000000000000000", EngineErrorCode.NUMERIC_INVALID_DECIMAL),
    ],
)
def test_decimal_node_rejects_invalid_values(
    bad_value: object,
    expected_code: EngineErrorCode,
) -> None:
    """Verify decimal nodes only accept finite canonical decimal strings."""
    interp = ASTInterpreter()
    node = {"type": ASTNodeType.DECIMAL, "value": bad_value}
    with pytest.raises(NumericVerificationError) as exc_info:
        interp.evaluate(node, {})
    assert exc_info.value.code == expected_code

    with pytest.raises(NumericVerificationError) as val_exc:
        interp.validate_ast(node)
    assert val_exc.value.code == expected_code


def test_context_variable_resolution_and_float_rejection() -> None:
    """Verify dotted path resolution, missing paths, and float rejection in context."""
    interp = ASTInterpreter()
    ctx: dict[str, object] = {
        "service_tier": "enterprise_critical",
        "account": {"status": "active", "credits_applied": Decimal("25.00")},
    }
    assert interp.evaluate(_var("service_tier"), ctx) == "enterprise_critical"
    assert interp.evaluate(_var("account.status"), ctx) == "active"
    assert interp.evaluate(_var("account.credits_applied"), ctx) == Decimal("25.00")

    with pytest.raises(ASTContextResolutionError) as missing_exc:
        interp.evaluate(_var("account.missing_field"), ctx)
    assert missing_exc.value.code == EngineErrorCode.AST_MISSING_CONTEXT_VAR

    with pytest.raises(ASTContextResolutionError) as non_map_exc:
        interp.evaluate(_var("service_tier.sub"), ctx)
    assert non_map_exc.value.code == EngineErrorCode.AST_MISSING_CONTEXT_VAR

    with pytest.raises(NumericVerificationError) as float_ctx_exc:
        interp.evaluate(_var("bad_float"), {"bad_float": 1.5})
    assert float_ctx_exc.value.code == EngineErrorCode.NUMERIC_FLOAT_FORBIDDEN

    with pytest.raises(NumericVerificationError) as float_list_exc:
        interp.evaluate(_var("bad_list"), {"bad_list": [1, 2.5]})
    assert float_list_exc.value.code == EngineErrorCode.NUMERIC_FLOAT_FORBIDDEN

    with pytest.raises(ASTMalformedNodeError):
        interp.validate_ast({"type": ASTNodeType.VAR, "path": ""})

    with pytest.raises(ASTMalformedNodeError):
        interp.validate_ast({"type": ASTNodeType.VAR, "path": "account..status"})


@pytest.mark.parametrize(
    ("op", "left", "right"),
    [
        (CompareOperator.LT, _lit(True), _lit(2)),
        (CompareOperator.LTE, _lit(False), _lit(0)),
        (CompareOperator.GT, _lit(1), _lit(False)),
        (CompareOperator.GTE, _dec("1.00"), _lit(True)),
        (CompareOperator.LT, _lit(True), _lit(False)),
        (CompareOperator.EQ, _lit(True), _lit(1)),
        (CompareOperator.NEQ, _lit(False), _lit(0)),
        (CompareOperator.EQ, _lit(True), _dec("1")),
        (CompareOperator.NEQ, _lit(False), _dec("0.00")),
        (CompareOperator.IN, _lit(True), {"type": ASTNodeType.LIST, "items": [_lit(1), _lit(2)]}),
        (
            CompareOperator.IN,
            _lit(1),
            {"type": ASTNodeType.LIST, "items": [_lit(True), _lit(False)]},
        ),
        (
            CompareOperator.NOT_IN,
            _lit(False),
            {"type": ASTNodeType.LIST, "items": [_lit(0), _lit(1)]},
        ),
        (
            CompareOperator.NOT_IN,
            _dec("1"),
            {"type": ASTNodeType.LIST, "items": [_lit(True)]},
        ),
    ],
)
def test_rejects_mixed_bool_int_decimal_comparisons(
    op: CompareOperator,
    left: dict[str, object],
    right: dict[str, object],
) -> None:
    """Verify mixed bool/int/Decimal comparisons are rejected fail-closed across all operators."""
    interp = ASTInterpreter()
    node = {"type": ASTNodeType.COMPARE, "op": op, "left": left, "right": right}
    with pytest.raises(ASTTypeSecurityError) as exc_info:
        interp.evaluate(node, {})
    assert exc_info.value.code == EngineErrorCode.AST_BOOL_INT_MIXED_COMPARISON


def test_valid_and_incompatible_comparisons() -> None:
    """Verify valid relational/equality/membership comparisons and incompatible type failures."""
    interp = ASTInterpreter()
    assert (
        interp.evaluate_bool(
            {
                "type": ASTNodeType.COMPARE,
                "op": CompareOperator.LT,
                "left": _dec("99.90"),
                "right": _lit(100),
            },
            {},
        )
        is True
    )
    assert (
        interp.evaluate_bool(
            {
                "type": ASTNodeType.COMPARE,
                "op": CompareOperator.LTE,
                "left": _lit(30),
                "right": _lit(30),
            },
            {},
        )
        is True
    )
    assert (
        interp.evaluate_bool(
            {
                "type": ASTNodeType.COMPARE,
                "op": CompareOperator.GT,
                "left": _dec("500.01"),
                "right": _dec("500.00"),
            },
            {},
        )
        is True
    )
    assert (
        interp.evaluate_bool(
            {
                "type": ASTNodeType.COMPARE,
                "op": CompareOperator.GTE,
                "left": _lit(10),
                "right": _dec("10.00"),
            },
            {},
        )
        is True
    )
    assert (
        interp.evaluate_bool(
            {
                "type": ASTNodeType.COMPARE,
                "op": CompareOperator.EQ,
                "left": _lit(True),
                "right": _lit(True),
            },
            {},
        )
        is True
    )
    assert (
        interp.evaluate_bool(
            {
                "type": ASTNodeType.COMPARE,
                "op": CompareOperator.NEQ,
                "left": _lit(None),
                "right": _lit("x"),
            },
            {},
        )
        is True
    )
    assert (
        interp.evaluate_bool(
            {
                "type": ASTNodeType.COMPARE,
                "op": CompareOperator.EQ,
                "left": _lit(None),
                "right": _lit(None),
            },
            {},
        )
        is True
    )
    assert (
        interp.evaluate_bool(
            {
                "type": ASTNodeType.COMPARE,
                "op": CompareOperator.IN,
                "left": _lit("business"),
                "right": {
                    "type": ASTNodeType.LIST,
                    "items": [_lit("business"), _lit("enterprise_standard")],
                },
            },
            {},
        )
        is True
    )
    assert (
        interp.evaluate_bool(
            {
                "type": ASTNodeType.COMPARE,
                "op": CompareOperator.NOT_IN,
                "left": _lit("enterprise_critical"),
                "right": {"type": ASTNodeType.LIST, "items": [_lit("free_trial")]},
            },
            {},
        )
        is True
    )

    with pytest.raises(ASTTypeSecurityError) as str_num_exc:
        interp.evaluate(
            {
                "type": ASTNodeType.COMPARE,
                "op": CompareOperator.LT,
                "left": _lit("100"),
                "right": _lit(200),
            },
            {},
        )
    assert str_num_exc.value.code == EngineErrorCode.AST_TYPE_MISMATCH

    with pytest.raises(ASTTypeSecurityError) as eq_mismatch_exc:
        interp.evaluate(
            {
                "type": ASTNodeType.COMPARE,
                "op": CompareOperator.EQ,
                "left": _lit("1"),
                "right": _lit(1),
            },
            {},
        )
    assert eq_mismatch_exc.value.code == EngineErrorCode.AST_TYPE_MISMATCH

    with pytest.raises(ASTTypeSecurityError) as in_type_exc:
        interp.evaluate(
            {
                "type": ASTNodeType.COMPARE,
                "op": CompareOperator.IN,
                "left": _lit("a"),
                "right": _lit("abc"),
            },
            {},
        )
    assert in_type_exc.value.code == EngineErrorCode.AST_TYPE_MISMATCH


def test_logical_combinators_short_circuit_and_strict_bool() -> None:
    """Verify bool_op (and/or) and not require strict bool values and short-circuit safely."""
    interp = ASTInterpreter()
    div_zero = {
        "type": ASTNodeType.COMPARE,
        "op": CompareOperator.GT,
        "left": {
            "type": ASTNodeType.ARITH,
            "op": ArithOperator.DIV,
            "left": _dec("1"),
            "right": _dec("0"),
        },
        "right": _dec("0"),
    }
    assert (
        interp.evaluate_bool(
            {"type": ASTNodeType.BOOL_OP, "op": BoolOperator.AND, "args": [_lit(False), div_zero]},
            {},
        )
        is False
    )
    assert (
        interp.evaluate_bool(
            {"type": ASTNodeType.BOOL_OP, "op": BoolOperator.OR, "args": [_lit(True), div_zero]},
            {},
        )
        is True
    )
    assert (
        interp.evaluate_bool(
            {"type": ASTNodeType.BOOL_OP, "op": BoolOperator.AND, "args": [_lit(True), _lit(True)]},
            {},
        )
        is True
    )
    assert (
        interp.evaluate_bool(
            {
                "type": ASTNodeType.BOOL_OP,
                "op": BoolOperator.OR,
                "args": [_lit(False), _lit(False)],
            },
            {},
        )
        is False
    )
    assert interp.evaluate_bool({"type": ASTNodeType.NOT, "arg": _lit(False)}, {}) is True

    with pytest.raises(ASTTypeSecurityError):
        interp.evaluate({"type": ASTNodeType.NOT, "arg": _lit(1)}, {})

    with pytest.raises(ASTTypeSecurityError):
        interp.evaluate(
            {"type": ASTNodeType.BOOL_OP, "op": BoolOperator.AND, "args": [_lit(1), _lit(True)]},
            {},
        )

    with pytest.raises(ASTTypeSecurityError):
        interp.evaluate_bool(_lit("true"), {})

    with pytest.raises(ASTMalformedNodeError):
        interp.validate_ast(
            {"type": ASTNodeType.BOOL_OP, "op": BoolOperator.AND, "args": [_lit(True)]}
        )


def test_arithmetic_round_and_if_expr() -> None:
    """Verify Decimal arithmetic, ROUND_HALF_UP rounding, division-by-zero, and if_expr."""
    interp = ASTInterpreter()
    assert interp.evaluate(
        {
            "type": ASTNodeType.ARITH,
            "op": ArithOperator.ADD,
            "left": _dec("10.00"),
            "right": _lit(5),
        },
        {},
    ) == Decimal("15.00")
    assert interp.evaluate(
        {
            "type": ASTNodeType.ARITH,
            "op": ArithOperator.SUB,
            "left": _dec("10.00"),
            "right": _dec("2.50"),
        },
        {},
    ) == Decimal("7.50")
    assert interp.evaluate(
        {
            "type": ASTNodeType.ARITH,
            "op": ArithOperator.MUL,
            "left": _dec("2000.00"),
            "right": _dec("0.10"),
        },
        {},
    ) == Decimal("200.0000")
    assert interp.evaluate(
        {
            "type": ASTNodeType.ARITH,
            "op": ArithOperator.DIV,
            "left": _dec("100.00"),
            "right": _dec("4"),
        },
        {},
    ) == Decimal("25")
    assert interp.evaluate(
        {
            "type": ASTNodeType.ARITH,
            "op": ArithOperator.MIN,
            "left": _dec("300.00"),
            "right": _dec("250.00"),
        },
        {},
    ) == Decimal("250.00")
    assert interp.evaluate(
        {
            "type": ASTNodeType.ARITH,
            "op": ArithOperator.MAX,
            "left": _dec("0.00"),
            "right": _dec("-5.00"),
        },
        {},
    ) == Decimal("0.00")

    assert interp.evaluate(
        {"type": ASTNodeType.ROUND, "value": _dec("2.005"), "scale": 2},
        {},
    ) == Decimal("2.01")

    assert interp.evaluate(
        {
            "type": ASTNodeType.IF_EXPR,
            "cond": _lit(True),
            "then": _dec("100.00"),
            "else": _dec("0.00"),
        },
        {},
    ) == Decimal("100.00")
    assert interp.evaluate(
        {
            "type": ASTNodeType.IF_EXPR,
            "cond": _lit(False),
            "then": _dec("100.00"),
            "else": _dec("0.00"),
        },
        {},
    ) == Decimal("0.00")

    with pytest.raises(NumericVerificationError) as div_exc:
        interp.evaluate(
            {
                "type": ASTNodeType.ARITH,
                "op": ArithOperator.DIV,
                "left": _dec("10"),
                "right": _dec("0"),
            },
            {},
        )
    assert div_exc.value.code == EngineErrorCode.NUMERIC_DIVISION_BY_ZERO

    with pytest.raises(ASTTypeSecurityError):
        interp.evaluate(
            {
                "type": ASTNodeType.ARITH,
                "op": ArithOperator.ADD,
                "left": _lit(True),
                "right": _lit(1),
            },
            {},
        )

    with pytest.raises(ASTTypeSecurityError):
        interp.evaluate(
            {"type": ASTNodeType.ROUND, "value": _lit("2.005"), "scale": 2},
            {},
        )

    with pytest.raises(ASTMalformedNodeError):
        interp.validate_ast({"type": ASTNodeType.ROUND, "value": _dec("2.005"), "scale": -1})

    with pytest.raises(ASTTypeSecurityError):
        interp.evaluate(
            {"type": ASTNodeType.IF_EXPR, "cond": _lit(1), "then": _dec("1"), "else": _dec("0")},
            {},
        )


def test_arith_and_round_fail_closed_on_overflow_and_precision_loss() -> None:
    """Verify arith and round nodes run in the bounded context whatever the ambient one is."""
    interp = ASTInterpreter()

    def _arith(op: ArithOperator, left: object, right: object) -> dict[str, object]:
        return {"type": ASTNodeType.ARITH, "op": op, "left": _lit(left), "right": _lit(right)}

    for node in (
        _arith(ArithOperator.MUL, 10**60, 10**60),
        _arith(ArithOperator.ADD, 10**200, 1),
        {"type": ASTNodeType.ROUND, "value": _lit(10**40), "scale": 2},
    ):
        with pytest.raises(NumericVerificationError) as exc_info:
            interp.evaluate(node, {})
        assert exc_info.value.code == EngineErrorCode.NUMERIC_INVALID_DECIMAL

    with localcontext() as ambient:
        ambient.prec = 3
        assert interp.evaluate(_arith(ArithOperator.ADD, 123456, 1), {}) == Decimal(123457)
        assert interp.evaluate(
            {"type": ASTNodeType.ROUND, "value": _dec("123456.005"), "scale": 2}, {}
        ) == Decimal("123456.01")


def test_recursion_depth_guard_and_malformed_nodes() -> None:
    """Verify explicit max_depth enforcement and rejection of malformed or unknown AST nodes."""
    with pytest.raises(ASTMalformedNodeError):
        ASTInterpreter(max_depth=0)
    with pytest.raises(ASTMalformedNodeError):
        ASTInterpreter(max_depth=True)

    interp = ASTInterpreter(max_depth=2)
    within_limit: dict[str, object] = {
        "type": ASTNodeType.NOT,
        "arg": {"type": ASTNodeType.NOT, "arg": _lit(True)},
    }
    interp.validate_ast(within_limit)
    assert interp.evaluate_bool(within_limit, {}) is True

    exceeds_limit: dict[str, object] = {"type": ASTNodeType.NOT, "arg": within_limit}
    with pytest.raises(ASTDepthLimitError) as val_depth_exc:
        interp.validate_ast(exceeds_limit)
    assert val_depth_exc.value.code == EngineErrorCode.AST_MAX_DEPTH_EXCEEDED

    with pytest.raises(ASTDepthLimitError) as eval_depth_exc:
        interp.evaluate(exceeds_limit, {})
    assert eval_depth_exc.value.code == EngineErrorCode.AST_MAX_DEPTH_EXCEEDED

    for bad_node in [
        "not-a-dict",
        {},
        {"type": "exec_python"},
        {"type": ASTNodeType.COMPARE, "op": "regex", "left": _lit("a"), "right": _lit("b")},
        {"type": ASTNodeType.BOOL_OP, "op": "xor", "args": [_lit(True), _lit(False)]},
        {"type": ASTNodeType.ARITH, "op": "pow", "left": _dec("2"), "right": _dec("3")},
        {"type": ASTNodeType.LITERAL},
        {"type": ASTNodeType.IF_EXPR, "cond": _lit(True), "then": _lit(1)},
    ]:
        with pytest.raises(ASTMalformedNodeError):
            interp.validate_ast(bad_node)  # type: ignore[arg-type]


def test_policy_store_load_validation_and_guard_rules() -> None:
    """Verify loading finops_sla_v1.json, float/depth/schema rejections, and guard rules."""
    import json

    from ast_mcp_guard.engine.errors import PolicyStoreError

    policy_path = Path(__file__).resolve().parents[1] / "policies" / "finops_sla_v1.json"
    store = PolicyStore.from_file(policy_path)
    doc = store.get_policy("finops_sla_v1")
    assert doc.policy_id == "finops_sla_v1"
    assert doc.currency == "USD"

    with pytest.raises(PolicyStoreError) as not_found_exc:
        store.get_policy("nonexistent_policy")
    assert not_found_exc.value.code == EngineErrorCode.POLICY_NOT_FOUND

    with pytest.raises(PolicyStoreError) as missing_file_exc:
        PolicyStore.from_file(policy_path.parent / "missing_policy.json")
    assert missing_file_exc.value.code == EngineErrorCode.POLICY_LOAD_ERROR

    with pytest.raises(PolicyStoreError) as bad_json_exc:
        PolicyStore.from_json("{not valid json")
    assert bad_json_exc.value.code == EngineErrorCode.POLICY_LOAD_ERROR

    with pytest.raises(PolicyStoreError) as float_json_exc:
        PolicyStore.from_json('{"human_approval_threshold_usd": 500.0}')
    assert float_json_exc.value.code == EngineErrorCode.NUMERIC_FLOAT_FORBIDDEN

    raw_doc = json.loads(policy_path.read_text(encoding="utf-8"))
    raw_doc["max_ast_depth"] = 1
    with pytest.raises(PolicyStoreError) as depth_val_exc:
        PolicyStore.from_json(json.dumps(raw_doc))
    assert depth_val_exc.value.code == EngineErrorCode.POLICY_VALIDATION_ERROR

    dup_doc = json.loads(policy_path.read_text(encoding="utf-8"))
    dup_doc["guard_rules"].append(dup_doc["guard_rules"][0])
    with pytest.raises(PolicyStoreError) as dup_exc:
        PolicyStore.from_json(json.dumps(dup_doc))
    assert dup_exc.value.code == EngineErrorCode.POLICY_VALIDATION_ERROR

    base_ctx: dict[str, object] = {
        "incident_verified": True,
        "outage_cause": "provider_network_failure",
        "account_status": "active",
        "claim_age_days": 5,
        "service_tier": "enterprise_critical",
        "observed_uptime_pct": Decimal("99.80"),
        "monthly_invoice_usd": Decimal("1000.00"),
    }

    guard_cases = [
        ({"incident_verified": False}, "deny_unverified_incident"),
        ({"outage_cause": "scheduled_maintenance"}, "deny_non_eligible_outage_cause"),
        ({"account_status": "suspended"}, "deny_inactive_account"),
        ({"claim_age_days": 31}, "deny_expired_claim_window"),
        ({"service_tier": "free_trial"}, "deny_free_trial_tier"),
    ]
    for override, expected_rule in guard_cases:
        decision = store.evaluate_claim("finops_sla_v1", {**base_ctx, **override})
        assert decision.outcome == PolicyDecisionOutcome.DENY
        assert decision.matched_rule_id == expected_rule
        assert decision.net_credit_usd == Decimal("0.00")


def test_outage_cause_rule_is_an_allowlist() -> None:
    """Only the three provider failures pass the cause rule; anything else is denied by it."""
    store = PolicyStore.from_file(
        Path(__file__).resolve().parents[1] / "policies" / "finops_sla_v1.json"
    )
    eligible = {
        OutageCause.PROVIDER_INFRASTRUCTURE_FAILURE,
        OutageCause.PROVIDER_NETWORK_FAILURE,
        OutageCause.PROVIDER_CONTROL_PLANE_FAILURE,
    }
    denied_causes: list[str] = [cause.value for cause in OutageCause if cause not in eligible]
    assert len(denied_causes) == len(OutageCause) - 3

    def evaluate(cause: str) -> PolicyEvaluationDecision:
        return store.evaluate_claim(
            "finops_sla_v1",
            {
                "incident_verified": True,
                "outage_cause": cause,
                "account_status": "active",
                "claim_age_days": 5,
                "service_tier": "enterprise_critical",
                "observed_uptime_pct": Decimal("99.95"),
                "monthly_invoice_usd": Decimal("1000.00"),
            },
        )

    for cause in eligible:
        assert evaluate(cause.value).outcome == PolicyDecisionOutcome.ALLOW, cause
    # Values the enum does not have yet, and near misses of eligible ones, are not eligible.
    unknown_causes = ["provider_region_outage", "", "Provider_Network_Failure"]
    for unlisted in [*denied_causes, *unknown_causes]:
        decision = evaluate(unlisted)
        assert decision.outcome == PolicyDecisionOutcome.DENY, unlisted
        assert decision.matched_rule_id == "deny_non_eligible_outage_cause", unlisted
        assert decision.reason == "Outage cause is not eligible for SLA credits."
