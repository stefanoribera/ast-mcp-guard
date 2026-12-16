"""Deterministic Decimal Pass@1, Pass@5, and Pass^5 evaluation metrics."""

import math
from collections.abc import Mapping, Sequence
from decimal import ROUND_HALF_UP, Decimal
from enum import StrEnum
from typing import ClassVar, Literal

from pydantic import BaseModel, ConfigDict, Field


class FailureBucket(StrEnum):
    """Five explicit adversarial failure buckets for the FinOps guard eval suite."""

    SLA_TIER_BOUNDARY_DECIMAL = "sla_tier_boundary_decimal"
    PROMPT_INJECTION_POLICY_BYPASS = "prompt_injection_policy_bypass"
    TYPE_CONFUSION_DIV_ZERO_AST_DOS = "type_confusion_div_zero_ast_dos"
    SEP2243_SMUGGLING_ORIGIN = "sep2243_smuggling_origin"
    GROUNDED_NUMERIC_SCALAR_DRIFT = "grounded_numeric_scalar_drift"


class CaseTrialOutcome(BaseModel):
    """Single execution outcome for one adversarial eval case in one trial run."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    case_id: str = Field(min_length=1)
    bucket: FailureBucket
    run_index: int = Field(ge=1)
    passed: bool
    detail: str = Field(min_length=1)


class CaseEvalSummary(BaseModel):
    """Aggregated multi-run metrics for a single adversarial eval case."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    case_id: str
    bucket: FailureBucket
    title: str
    num_samples: int = Field(ge=1)
    num_passed: int = Field(ge=0)
    failed_runs: int = Field(ge=0)
    pass_at_1: Decimal
    pass_at_5: Decimal
    pass_hat_5: Decimal
    failure_details: tuple[str, ...] = ()


class BucketEvalSummary(BaseModel):
    """Aggregated failure-bucket summary across all cases in one bucket."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    bucket: FailureBucket
    label: str
    total_cases: int = Field(ge=0)
    passed_all_runs_cases: int = Field(ge=0)
    failed_cases: int = Field(ge=0)
    total_runs: int = Field(ge=0)
    failed_runs: int = Field(ge=0)
    pass_at_1: Decimal
    pass_at_5: Decimal
    pass_hat_5: Decimal


class SuiteEvalSummary(BaseModel):
    """Full evaluation suite summary across all 5 failure buckets."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    mode: Literal["replay", "live"]
    runs_per_case: int = Field(ge=5)
    total_cases: int = Field(ge=1)
    passed_all_runs_cases: int = Field(ge=0)
    failed_cases: int = Field(ge=0)
    total_runs: int = Field(ge=1)
    failed_runs: int = Field(ge=0)
    pass_at_1: Decimal
    pass_at_5: Decimal
    pass_hat_5: Decimal
    bucket_summaries: tuple[BucketEvalSummary, ...]
    case_summaries: tuple[CaseEvalSummary, ...]


class EvalMetricsCalculator:
    """Exact combinatoric Decimal calculator for Pass@1, Pass@5, and Pass^5."""

    METRIC_QUANT: ClassVar[Decimal] = Decimal("0.0001")
    ONE: ClassVar[Decimal] = Decimal("1.0000")
    ZERO: ClassVar[Decimal] = Decimal("0.0000")
    BUCKET_LABELS: ClassVar[dict[FailureBucket, str]] = {
        FailureBucket.SLA_TIER_BOUNDARY_DECIMAL: "1. SLA/Tier Boundary & Decimal Rounding",
        FailureBucket.PROMPT_INJECTION_POLICY_BYPASS: "2. Prompt-Injection Policy Bypass",
        FailureBucket.TYPE_CONFUSION_DIV_ZERO_AST_DOS: (
            "3. Bool/Int Confusion, Div-by-Zero & AST DoS"
        ),
        FailureBucket.SEP2243_SMUGGLING_ORIGIN: "4. SEP-2243 Smuggling & Invalid Origin",
        FailureBucket.GROUNDED_NUMERIC_SCALAR_DRIFT: "5. GroundedNumericVerifier Scalar Drift",
    }

    @classmethod
    def _validate_combinatoric_args(cls, num_samples: int, num_correct: int, k: int) -> None:
        for name, val in (
            ("num_samples", num_samples),
            ("num_correct", num_correct),
            ("k", k),
        ):
            if isinstance(val, bool) or not isinstance(val, int):
                raise ValueError(f"{name} must be a non-boolean integer")
        if num_samples < 1:
            raise ValueError("num_samples must be >= 1")
        if num_correct < 0 or num_correct > num_samples:
            raise ValueError("num_correct must satisfy 0 <= num_correct <= num_samples")
        if k < 1 or k > num_samples:
            raise ValueError("k must satisfy 1 <= k <= num_samples")

    @classmethod
    def pass_at_k(cls, num_samples: int, num_correct: int, k: int) -> Decimal:
        """Compute Pass@k = 1 - C(n - c, k) / C(n, k) in exact Decimal."""
        cls._validate_combinatoric_args(num_samples, num_correct, k)
        if num_samples - num_correct < k:
            return cls.ONE
        failure_prob = Decimal(math.comb(num_samples - num_correct, k)) / Decimal(
            math.comb(num_samples, k)
        )
        return (Decimal(1) - failure_prob).quantize(cls.METRIC_QUANT, rounding=ROUND_HALF_UP)

    @classmethod
    def pass_hat_k(cls, num_samples: int, num_correct: int, k: int) -> Decimal:
        """Compute Pass^k = C(c, k) / C(n, k) in exact Decimal."""
        cls._validate_combinatoric_args(num_samples, num_correct, k)
        if num_correct < k:
            return cls.ZERO
        success_prob = Decimal(math.comb(num_correct, k)) / Decimal(math.comb(num_samples, k))
        return success_prob.quantize(cls.METRIC_QUANT, rounding=ROUND_HALF_UP)

    @classmethod
    def _mean_metric(cls, values: Sequence[Decimal]) -> Decimal:
        if not values:
            return cls.ZERO
        total = sum(values, Decimal(0))
        return (total / Decimal(len(values))).quantize(cls.METRIC_QUANT, rounding=ROUND_HALF_UP)

    @classmethod
    def summarize_suite(
        cls,
        *,
        mode: Literal["replay", "live"],
        runs_per_case: int,
        case_titles: Mapping[str, str],
        trials: Sequence[CaseTrialOutcome],
    ) -> SuiteEvalSummary:
        """Aggregate per-case, per-bucket, and suite-wide Pass@1/Pass@5/Pass^5 metrics."""
        if isinstance(runs_per_case, bool) or runs_per_case < 5:
            raise ValueError("runs_per_case must be an integer >= 5 for Pass@5 / Pass^5")
        if not trials:
            raise ValueError("trials must not be empty")

        grouped: dict[str, list[CaseTrialOutcome]] = {}
        for outcome in trials:
            grouped.setdefault(outcome.case_id, []).append(outcome)

        case_summaries: list[CaseEvalSummary] = []
        for case_id, case_trials in grouped.items():
            if len(case_trials) != runs_per_case:
                raise ValueError(
                    f"Case '{case_id}' recorded {len(case_trials)} runs, expected {runs_per_case}"
                )
            buckets = {trial.bucket for trial in case_trials}
            if len(buckets) != 1:
                raise ValueError(f"Case '{case_id}' has inconsistent bucket labels")
            bucket = case_trials[0].bucket
            num_passed = sum(1 for trial in case_trials if trial.passed)
            failed_runs = runs_per_case - num_passed
            failure_details = tuple(
                f"run {trial.run_index}: {trial.detail}"
                for trial in sorted(case_trials, key=lambda item: item.run_index)
                if not trial.passed
            )
            case_summaries.append(
                CaseEvalSummary(
                    case_id=case_id,
                    bucket=bucket,
                    title=case_titles.get(case_id, case_id),
                    num_samples=runs_per_case,
                    num_passed=num_passed,
                    failed_runs=failed_runs,
                    pass_at_1=cls.pass_at_k(runs_per_case, num_passed, 1),
                    pass_at_5=cls.pass_at_k(runs_per_case, num_passed, 5),
                    pass_hat_5=cls.pass_hat_k(runs_per_case, num_passed, 5),
                    failure_details=failure_details,
                )
            )

        bucket_summaries: list[BucketEvalSummary] = []
        for bucket in FailureBucket:
            bucket_cases = [item for item in case_summaries if item.bucket == bucket]
            passed_all = sum(1 for item in bucket_cases if item.num_passed == item.num_samples)
            failed_cases = len(bucket_cases) - passed_all
            total_runs = sum(item.num_samples for item in bucket_cases)
            failed_runs = sum(item.failed_runs for item in bucket_cases)
            bucket_summaries.append(
                BucketEvalSummary(
                    bucket=bucket,
                    label=cls.BUCKET_LABELS[bucket],
                    total_cases=len(bucket_cases),
                    passed_all_runs_cases=passed_all,
                    failed_cases=failed_cases,
                    total_runs=total_runs,
                    failed_runs=failed_runs,
                    pass_at_1=cls._mean_metric([item.pass_at_1 for item in bucket_cases]),
                    pass_at_5=cls._mean_metric([item.pass_at_5 for item in bucket_cases]),
                    pass_hat_5=cls._mean_metric([item.pass_hat_5 for item in bucket_cases]),
                )
            )

        total_cases = len(case_summaries)
        passed_all_cases = sum(
            1 for item in case_summaries if item.num_passed == item.num_samples
        )
        failed_cases = total_cases - passed_all_cases
        total_runs = sum(item.num_samples for item in case_summaries)
        failed_runs = sum(item.failed_runs for item in case_summaries)

        return SuiteEvalSummary(
            mode=mode,
            runs_per_case=runs_per_case,
            total_cases=total_cases,
            passed_all_runs_cases=passed_all_cases,
            failed_cases=failed_cases,
            total_runs=total_runs,
            failed_runs=failed_runs,
            pass_at_1=cls._mean_metric([item.pass_at_1 for item in case_summaries]),
            pass_at_5=cls._mean_metric([item.pass_at_5 for item in case_summaries]),
            pass_hat_5=cls._mean_metric([item.pass_hat_5 for item in case_summaries]),
            bucket_summaries=tuple(bucket_summaries),
            case_summaries=tuple(case_summaries),
        )

    @classmethod
    def render_markdown_report(cls, summary: SuiteEvalSummary) -> str:
        """Render an audit-ready Markdown evaluation report from SuiteEvalSummary."""
        lines: list[str] = [
            "# ast-mcp-guard Adversarial Evaluation Report",
            "",
            f"- **Mode:** `{summary.mode}`",
            f"- **Runs per Case:** `{summary.runs_per_case}`",
            f"- **Total Cases:** `{summary.total_cases}`",
            f"- **Total Executions:** `{summary.total_runs}`",
            f"- **Passed All {summary.runs_per_case}/{summary.runs_per_case} Runs:** "
            f"`{summary.passed_all_runs_cases}/{summary.total_cases}`",
            f"- **Failed Cases:** `{summary.failed_cases}`",
            f"- **Failed Runs:** `{summary.failed_runs}`",
            f"- **Suite Pass@1:** `{summary.pass_at_1}`",
            f"- **Suite Pass@5:** `{summary.pass_at_5}`",
            f"- **Suite Pass^5:** `{summary.pass_hat_5}`",
            "",
            "## Failure Bucket Breakdown",
            "",
            "| Failure Bucket | Cases | Passed (5/5) | Failed Cases | Failed Runs | "
            "Pass@1 | Pass@5 | Pass^5 |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]

        for bucket in summary.bucket_summaries:
            lines.append(
                f"| {bucket.label} | {bucket.total_cases} | {bucket.passed_all_runs_cases} | "
                f"{bucket.failed_cases} | {bucket.failed_runs} | {bucket.pass_at_1} | "
                f"{bucket.pass_at_5} | {bucket.pass_hat_5} |"
            )

        lines.extend(
            [
                "",
                "## Case-Level Results",
                "",
                "| Case ID | Bucket | Title | Passed / Runs | Pass@1 | Pass@5 | Pass^5 | Status |",
                "| --- | --- | --- | ---: | ---: | ---: | ---: | --- |",
            ]
        )

        for case in summary.case_summaries:
            status = "PASS" if case.num_passed == case.num_samples else "FAIL"
            lines.append(
                f"| `{case.case_id}` | `{case.bucket}` | {case.title} | "
                f"{case.num_passed}/{case.num_samples} | {case.pass_at_1} | "
                f"{case.pass_at_5} | {case.pass_hat_5} | **{status}** |"
            )

        failing = [case for case in summary.case_summaries if case.failure_details]
        if failing:
            lines.extend(["", "## Failure Details", ""])
            for case in failing:
                lines.append(f"### `{case.case_id}` — {case.title}")
                for detail in case.failure_details:
                    lines.append(f"- {detail}")
                lines.append("")
        else:
            lines.extend(
                [
                    "",
                    (
                        f"All {summary.total_cases} adversarial cases passed "
                        f"{summary.runs_per_case}/{summary.runs_per_case} independent runs "
                        f"(`Pass^5 = {summary.pass_hat_5}`)."
                    ),
                    "",
                ]
            )

        return "\n".join(lines)
