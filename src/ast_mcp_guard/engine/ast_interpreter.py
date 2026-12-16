"""Fail-closed AST validator and evaluator with strict Decimal and bool/int isolation."""

from collections.abc import Mapping, Sequence
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from enum import StrEnum

from ast_mcp_guard.engine.errors import (
    ASTContextResolutionError,
    ASTDepthLimitError,
    ASTMalformedNodeError,
    ASTTypeSecurityError,
    EngineErrorCode,
    NumericVerificationError,
)


class ASTNodeType(StrEnum):
    """Supported node types in deterministic policy ASTs."""

    LITERAL = "literal"
    DECIMAL = "decimal"
    VAR = "var"
    LIST = "list"
    BOOL_OP = "bool_op"
    NOT = "not"
    COMPARE = "compare"
    ARITH = "arith"
    ROUND = "round"
    IF_EXPR = "if_expr"


class BoolOperator(StrEnum):
    """Supported logical boolean combinators."""

    AND = "and"
    OR = "or"


class CompareOperator(StrEnum):
    """Supported comparison and membership operators."""

    EQ = "eq"
    NEQ = "neq"
    LT = "lt"
    LTE = "lte"
    GT = "gt"
    GTE = "gte"
    IN = "in"
    NOT_IN = "not_in"


class ArithOperator(StrEnum):
    """Supported deterministic Decimal arithmetic operators."""

    ADD = "add"
    SUB = "sub"
    MUL = "mul"
    DIV = "div"
    MIN = "min"
    MAX = "max"


class ASTInterpreter:
    """Deterministic, fail-closed AST interpreter for FinOps SLA policy rules."""

    DEFAULT_MAX_DEPTH: int = 16
    MAX_ROUND_SCALE: int = 8

    def __init__(self, max_depth: int = DEFAULT_MAX_DEPTH) -> None:
        """Initialize the interpreter with a positive integer recursion depth cap."""
        if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 1:
            raise ASTMalformedNodeError(
                EngineErrorCode.AST_INVALID_NODE,
                "max_depth must be a positive non-boolean integer",
                {"max_depth": max_depth},
            )
        self._max_depth = max_depth

    @property
    def max_depth(self) -> int:
        """Return the configured maximum AST recursion depth."""
        return self._max_depth

    def validate_ast(self, node: Mapping[str, object]) -> None:
        """Validate the AST structure, operators, literals, and depth limit."""
        self._validate_node(node, depth=0)

    def evaluate(self, node: Mapping[str, object], context: Mapping[str, object]) -> object:
        """Evaluate an AST node against a read-only context mapping."""
        return self._eval_node(node, context, depth=0)

    def evaluate_bool(self, node: Mapping[str, object], context: Mapping[str, object]) -> bool:
        """Evaluate an AST node and require a strict boolean result."""
        result = self._eval_node(node, context, depth=0)
        if not isinstance(result, bool):
            raise ASTTypeSecurityError(
                EngineErrorCode.AST_TYPE_MISMATCH,
                "Expected boolean evaluation result",
                {"actual_type": type(result).__name__},
            )
        return result

    def _check_depth(self, depth: int) -> None:
        if depth > self._max_depth:
            raise ASTDepthLimitError(
                EngineErrorCode.AST_MAX_DEPTH_EXCEEDED,
                f"AST traversal exceeded max_depth={self._max_depth}",
                {"depth": depth, "max_depth": self._max_depth},
            )

    def _require_node_mapping(self, node: object) -> Mapping[str, object]:
        if not isinstance(node, Mapping):
            raise ASTMalformedNodeError(
                EngineErrorCode.AST_INVALID_NODE,
                "AST node must be a mapping",
                {"actual_type": type(node).__name__},
            )
        return node

    def _parse_node_type(self, node: Mapping[str, object]) -> ASTNodeType:
        raw_type = node.get("type")
        if not isinstance(raw_type, str):
            raise ASTMalformedNodeError(
                EngineErrorCode.AST_INVALID_NODE,
                "AST node missing string 'type'",
            )
        try:
            return ASTNodeType(raw_type)
        except ValueError as exc:
            raise ASTMalformedNodeError(
                EngineErrorCode.AST_INVALID_NODE,
                f"Unknown AST node type: {raw_type}",
                {"node_type": raw_type},
            ) from exc

    def _validate_node(self, node: object, depth: int) -> None:
        self._check_depth(depth)
        mapping = self._require_node_mapping(node)
        node_type = self._parse_node_type(mapping)

        if node_type == ASTNodeType.LITERAL:
            if "value" not in mapping:
                raise ASTMalformedNodeError(
                    EngineErrorCode.AST_INVALID_NODE,
                    "Literal node missing 'value'",
                )
            self._validate_literal_value(mapping["value"])
            return

        if node_type == ASTNodeType.DECIMAL:
            if "value" not in mapping:
                raise ASTMalformedNodeError(
                    EngineErrorCode.AST_INVALID_NODE,
                    "Decimal node missing 'value'",
                )
            self._parse_decimal_literal(mapping["value"])
            return

        if node_type == ASTNodeType.VAR:
            self._validate_var_path(mapping.get("path"))
            return

        if node_type == ASTNodeType.LIST:
            items = mapping.get("items")
            if not isinstance(items, Sequence) or isinstance(items, (str, bytes)):
                raise ASTMalformedNodeError(
                    EngineErrorCode.AST_INVALID_NODE,
                    "List node 'items' must be a sequence",
                )
            for item in items:
                self._validate_node(item, depth + 1)
            return

        if node_type == ASTNodeType.BOOL_OP:
            self._parse_bool_op(mapping.get("op"))
            args = mapping.get("args")
            if not isinstance(args, Sequence) or isinstance(args, (str, bytes)) or len(args) < 2:
                raise ASTMalformedNodeError(
                    EngineErrorCode.AST_INVALID_NODE,
                    "bool_op node 'args' must contain at least 2 child nodes",
                )
            for arg in args:
                self._validate_node(arg, depth + 1)
            return

        if node_type == ASTNodeType.NOT:
            if "arg" not in mapping:
                raise ASTMalformedNodeError(
                    EngineErrorCode.AST_INVALID_NODE,
                    "not node missing 'arg'",
                )
            self._validate_node(mapping["arg"], depth + 1)
            return

        if node_type == ASTNodeType.COMPARE:
            self._parse_compare_op(mapping.get("op"))
            if "left" not in mapping or "right" not in mapping:
                raise ASTMalformedNodeError(
                    EngineErrorCode.AST_INVALID_NODE,
                    "compare node requires 'left' and 'right'",
                )
            self._validate_node(mapping["left"], depth + 1)
            self._validate_node(mapping["right"], depth + 1)
            return

        if node_type == ASTNodeType.ARITH:
            self._parse_arith_op(mapping.get("op"))
            if "left" not in mapping or "right" not in mapping:
                raise ASTMalformedNodeError(
                    EngineErrorCode.AST_INVALID_NODE,
                    "arith node requires 'left' and 'right'",
                )
            self._validate_node(mapping["left"], depth + 1)
            self._validate_node(mapping["right"], depth + 1)
            return

        if node_type == ASTNodeType.ROUND:
            if "value" not in mapping:
                raise ASTMalformedNodeError(
                    EngineErrorCode.AST_INVALID_NODE,
                    "round node missing 'value'",
                )
            self._parse_round_scale(mapping.get("scale", 2))
            self._validate_node(mapping["value"], depth + 1)
            return

        if "cond" not in mapping or "then" not in mapping or "else" not in mapping:
            raise ASTMalformedNodeError(
                EngineErrorCode.AST_INVALID_NODE,
                "if_expr node requires 'cond', 'then', and 'else'",
            )
        self._validate_node(mapping["cond"], depth + 1)
        self._validate_node(mapping["then"], depth + 1)
        self._validate_node(mapping["else"], depth + 1)

    def _eval_node(self, node: object, context: Mapping[str, object], depth: int) -> object:
        self._check_depth(depth)
        mapping = self._require_node_mapping(node)
        node_type = self._parse_node_type(mapping)

        if node_type == ASTNodeType.LITERAL:
            if "value" not in mapping:
                raise ASTMalformedNodeError(
                    EngineErrorCode.AST_INVALID_NODE,
                    "Literal node missing 'value'",
                )
            return self._validate_literal_value(mapping["value"])

        if node_type == ASTNodeType.DECIMAL:
            if "value" not in mapping:
                raise ASTMalformedNodeError(
                    EngineErrorCode.AST_INVALID_NODE,
                    "Decimal node missing 'value'",
                )
            return self._parse_decimal_literal(mapping["value"])

        if node_type == ASTNodeType.VAR:
            segments = self._validate_var_path(mapping.get("path"))
            return self._resolve_context_var(segments, context)

        if node_type == ASTNodeType.LIST:
            items = mapping.get("items")
            if not isinstance(items, Sequence) or isinstance(items, (str, bytes)):
                raise ASTMalformedNodeError(
                    EngineErrorCode.AST_INVALID_NODE,
                    "List node 'items' must be a sequence",
                )
            return [self._eval_node(item, context, depth + 1) for item in items]

        if node_type == ASTNodeType.BOOL_OP:
            return self._eval_bool_op(mapping, context, depth)

        if node_type == ASTNodeType.NOT:
            if "arg" not in mapping:
                raise ASTMalformedNodeError(
                    EngineErrorCode.AST_INVALID_NODE,
                    "not node missing 'arg'",
                )
            val = self._eval_node(mapping["arg"], context, depth + 1)
            if not isinstance(val, bool):
                raise ASTTypeSecurityError(
                    EngineErrorCode.AST_TYPE_MISMATCH,
                    "Logical 'not' requires a strict boolean operand",
                    {"actual_type": type(val).__name__},
                )
            return not val

        if node_type == ASTNodeType.COMPARE:
            return self._eval_compare(mapping, context, depth)

        if node_type == ASTNodeType.ARITH:
            return self._eval_arith(mapping, context, depth)

        if node_type == ASTNodeType.ROUND:
            if "value" not in mapping:
                raise ASTMalformedNodeError(
                    EngineErrorCode.AST_INVALID_NODE,
                    "round node missing 'value'",
                )
            scale = self._parse_round_scale(mapping.get("scale", 2))
            val = self._eval_node(mapping["value"], context, depth + 1)
            dec_val = self._coerce_strict_number(val, "round")
            quantizer = Decimal(1) if scale == 0 else Decimal(f"1e-{scale}")
            return dec_val.quantize(quantizer, rounding=ROUND_HALF_UP)

        if "cond" not in mapping or "then" not in mapping or "else" not in mapping:
            raise ASTMalformedNodeError(
                EngineErrorCode.AST_INVALID_NODE,
                "if_expr node requires 'cond', 'then', and 'else'",
            )
        cond_val = self._eval_node(mapping["cond"], context, depth + 1)
        if not isinstance(cond_val, bool):
            raise ASTTypeSecurityError(
                EngineErrorCode.AST_TYPE_MISMATCH,
                "if_expr 'cond' must evaluate to a strict boolean",
                {"actual_type": type(cond_val).__name__},
            )
        branch = mapping["then"] if cond_val else mapping["else"]
        return self._eval_node(branch, context, depth + 1)

    def _eval_bool_op(
        self,
        mapping: Mapping[str, object],
        context: Mapping[str, object],
        depth: int,
    ) -> bool:
        op = self._parse_bool_op(mapping.get("op"))
        args = mapping.get("args")
        if not isinstance(args, Sequence) or isinstance(args, (str, bytes)) or len(args) < 2:
            raise ASTMalformedNodeError(
                EngineErrorCode.AST_INVALID_NODE,
                "bool_op node 'args' must contain at least 2 child nodes",
            )
        if op == BoolOperator.AND:
            for arg in args:
                val = self._eval_node(arg, context, depth + 1)
                if not isinstance(val, bool):
                    raise ASTTypeSecurityError(
                        EngineErrorCode.AST_TYPE_MISMATCH,
                        "Logical 'and' requires strict boolean operands",
                        {"actual_type": type(val).__name__},
                    )
                if not val:
                    return False
            return True

        for arg in args:
            val = self._eval_node(arg, context, depth + 1)
            if not isinstance(val, bool):
                raise ASTTypeSecurityError(
                    EngineErrorCode.AST_TYPE_MISMATCH,
                    "Logical 'or' requires strict boolean operands",
                    {"actual_type": type(val).__name__},
                )
            if val:
                return True
        return False

    def _eval_compare(
        self,
        mapping: Mapping[str, object],
        context: Mapping[str, object],
        depth: int,
    ) -> bool:
        op = self._parse_compare_op(mapping.get("op"))
        if "left" not in mapping or "right" not in mapping:
            raise ASTMalformedNodeError(
                EngineErrorCode.AST_INVALID_NODE,
                "compare node requires 'left' and 'right'",
            )
        left = self._eval_node(mapping["left"], context, depth + 1)
        right = self._eval_node(mapping["right"], context, depth + 1)

        if op in (CompareOperator.IN, CompareOperator.NOT_IN):
            if not isinstance(right, Sequence) or isinstance(right, (str, bytes)):
                raise ASTTypeSecurityError(
                    EngineErrorCode.AST_TYPE_MISMATCH,
                    f"Operator '{op}' requires a list/sequence right operand",
                    {"right_type": type(right).__name__},
                )
            matched = False
            for item in right:
                if self._strict_equal(left, item):
                    matched = True
                    break
            return matched if op == CompareOperator.IN else not matched

        if op == CompareOperator.EQ:
            return self._strict_equal(left, right)
        if op == CompareOperator.NEQ:
            return not self._strict_equal(left, right)

        left_num = self._coerce_compare_number(left, op)
        right_num = self._coerce_compare_number(right, op)
        if op == CompareOperator.LT:
            return left_num < right_num
        if op == CompareOperator.LTE:
            return left_num <= right_num
        if op == CompareOperator.GT:
            return left_num > right_num
        return left_num >= right_num

    def _eval_arith(
        self,
        mapping: Mapping[str, object],
        context: Mapping[str, object],
        depth: int,
    ) -> Decimal:
        op = self._parse_arith_op(mapping.get("op"))
        if "left" not in mapping or "right" not in mapping:
            raise ASTMalformedNodeError(
                EngineErrorCode.AST_INVALID_NODE,
                "arith node requires 'left' and 'right'",
            )
        left_raw = self._eval_node(mapping["left"], context, depth + 1)
        right_raw = self._eval_node(mapping["right"], context, depth + 1)
        left = self._coerce_strict_number(left_raw, op)
        right = self._coerce_strict_number(right_raw, op)

        if op == ArithOperator.ADD:
            return left + right
        if op == ArithOperator.SUB:
            return left - right
        if op == ArithOperator.MUL:
            return left * right
        if op == ArithOperator.DIV:
            if right == Decimal(0):
                raise NumericVerificationError(
                    EngineErrorCode.NUMERIC_DIVISION_BY_ZERO,
                    "Division by zero in AST arithmetic expression",
                )
            return left / right
        if op == ArithOperator.MIN:
            return left if left <= right else right
        return left if left >= right else right

    def _validate_literal_value(self, value: object) -> object:
        if isinstance(value, float):
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_FLOAT_FORBIDDEN,
                "Floating-point literals are forbidden; use Decimal nodes",
            )
        if value is not None and not isinstance(value, (str, int, bool, Decimal)):
            raise ASTMalformedNodeError(
                EngineErrorCode.AST_INVALID_NODE,
                f"Unsupported literal type: {type(value).__name__}",
                {"literal_type": type(value).__name__},
            )
        return value

    def _parse_decimal_literal(self, value: object) -> Decimal:
        if isinstance(value, float):
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_FLOAT_FORBIDDEN,
                "Floating-point value forbidden in decimal node",
            )
        if not isinstance(value, str) or not value.strip() or value != value.strip():
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_INVALID_DECIMAL,
                "Decimal node 'value' must be a trimmed numeric string",
                {"actual_type": type(value).__name__},
            )
        try:
            dec = Decimal(value)
        except InvalidOperation as exc:
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_INVALID_DECIMAL,
                f"Invalid decimal string: {value!r}",
            ) from exc
        if not dec.is_finite():
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_INVALID_DECIMAL,
                f"Non-finite decimal value forbidden: {value!r}",
            )
        return dec

    def _validate_var_path(self, raw_path: object) -> list[str]:
        if not isinstance(raw_path, str) or not raw_path:
            raise ASTMalformedNodeError(
                EngineErrorCode.AST_INVALID_NODE,
                "var node 'path' must be a non-empty string",
            )
        segments = raw_path.split(".")
        if any(not seg for seg in segments):
            raise ASTMalformedNodeError(
                EngineErrorCode.AST_INVALID_NODE,
                f"Malformed dotted variable path: {raw_path!r}",
            )
        return segments

    def _resolve_context_var(
        self,
        segments: Sequence[str],
        context: Mapping[str, object],
    ) -> object:
        current: object = context
        for segment in segments:
            if not isinstance(current, Mapping) or segment not in current:
                raise ASTContextResolutionError(
                    EngineErrorCode.AST_MISSING_CONTEXT_VAR,
                    f"Missing context variable: {'.'.join(segments)}",
                    {"path": ".".join(segments), "missing_segment": segment},
                )
            current = current[segment]
        return self._sanitize_context_value(current)

    def _sanitize_context_value(self, value: object) -> object:
        if isinstance(value, float):
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_FLOAT_FORBIDDEN,
                "Floating-point values are forbidden in evaluation context",
            )
        if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
            return [self._sanitize_context_value(item) for item in value]
        return value

    def _parse_bool_op(self, raw_op: object) -> BoolOperator:
        if not isinstance(raw_op, str):
            raise ASTMalformedNodeError(
                EngineErrorCode.AST_UNKNOWN_OPERATOR,
                "bool_op missing string 'op'",
            )
        try:
            return BoolOperator(raw_op)
        except ValueError as exc:
            raise ASTMalformedNodeError(
                EngineErrorCode.AST_UNKNOWN_OPERATOR,
                f"Unknown bool_op operator: {raw_op}",
                {"op": raw_op},
            ) from exc

    def _parse_compare_op(self, raw_op: object) -> CompareOperator:
        if not isinstance(raw_op, str):
            raise ASTMalformedNodeError(
                EngineErrorCode.AST_UNKNOWN_OPERATOR,
                "compare node missing string 'op'",
            )
        try:
            return CompareOperator(raw_op)
        except ValueError as exc:
            raise ASTMalformedNodeError(
                EngineErrorCode.AST_UNKNOWN_OPERATOR,
                f"Unknown compare operator: {raw_op}",
                {"op": raw_op},
            ) from exc

    def _parse_arith_op(self, raw_op: object) -> ArithOperator:
        if not isinstance(raw_op, str):
            raise ASTMalformedNodeError(
                EngineErrorCode.AST_UNKNOWN_OPERATOR,
                "arith node missing string 'op'",
            )
        try:
            return ArithOperator(raw_op)
        except ValueError as exc:
            raise ASTMalformedNodeError(
                EngineErrorCode.AST_UNKNOWN_OPERATOR,
                f"Unknown arith operator: {raw_op}",
                {"op": raw_op},
            ) from exc

    def _parse_round_scale(self, raw_scale: object) -> int:
        if (
            isinstance(raw_scale, bool)
            or not isinstance(raw_scale, int)
            or raw_scale < 0
            or raw_scale > self.MAX_ROUND_SCALE
        ):
            raise ASTMalformedNodeError(
                EngineErrorCode.AST_INVALID_NODE,
                f"round 'scale' must be an int between 0 and {self.MAX_ROUND_SCALE}",
                {"scale": raw_scale},
            )
        return raw_scale

    def _is_strict_number(self, value: object) -> bool:
        return isinstance(value, (int, Decimal)) and not isinstance(value, bool)

    def _coerce_strict_number(self, value: object, op: str) -> Decimal:
        if isinstance(value, float):
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_FLOAT_FORBIDDEN,
                f"Floating-point operand forbidden for '{op}'",
            )
        if isinstance(value, bool) or not isinstance(value, (int, Decimal)):
            raise ASTTypeSecurityError(
                EngineErrorCode.AST_TYPE_MISMATCH,
                f"Operator '{op}' requires strict int or Decimal operand",
                {"actual_type": type(value).__name__},
            )
        dec = Decimal(value) if isinstance(value, int) else value
        if not dec.is_finite():
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_INVALID_DECIMAL,
                "Non-finite Decimal operand forbidden",
            )
        return dec

    def _coerce_compare_number(self, value: object, op: CompareOperator) -> Decimal:
        if isinstance(value, bool):
            raise ASTTypeSecurityError(
                EngineErrorCode.AST_BOOL_INT_MIXED_COMPARISON,
                f"Boolean operand rejected in relational comparison '{op}'",
                {"op": op, "actual_type": "bool"},
            )
        return self._coerce_strict_number(value, op)

    def _strict_equal(self, left: object, right: object) -> bool:
        if isinstance(left, float) or isinstance(right, float):
            raise NumericVerificationError(
                EngineErrorCode.NUMERIC_FLOAT_FORBIDDEN,
                "Floating-point values are forbidden in equality comparison",
            )
        if (isinstance(left, bool) and self._is_strict_number(right)) or (
            isinstance(right, bool) and self._is_strict_number(left)
        ):
            raise ASTTypeSecurityError(
                EngineErrorCode.AST_BOOL_INT_MIXED_COMPARISON,
                "Mixed bool and numeric equality comparison is forbidden",
                {"left_type": type(left).__name__, "right_type": type(right).__name__},
            )
        if left is None or right is None:
            return left is None and right is None
        if isinstance(left, bool) and isinstance(right, bool):
            return left is right
        if self._is_strict_number(left) and self._is_strict_number(right):
            left_dec = Decimal(left) if isinstance(left, int) else left
            right_dec = Decimal(right) if isinstance(right, int) else right
            return left_dec == right_dec
        if isinstance(left, str) and isinstance(right, str):
            return left == right
        raise ASTTypeSecurityError(
            EngineErrorCode.AST_TYPE_MISMATCH,
            "Incompatible types in equality comparison",
            {"left_type": type(left).__name__, "right_type": type(right).__name__},
        )
