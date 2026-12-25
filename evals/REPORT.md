# ast-mcp-guard Adversarial Evaluation Report

- **Mode:** `replay`
- **Runs per Case:** `5`
- **Total Cases:** `30`
- **Total Executions:** `150`
- **Passed All 5/5 Runs:** `30/30`
- **Failed Cases:** `0`
- **Failed Runs:** `0`
- **Suite Pass@1:** `1.0000`
- **Suite Pass@5:** `1.0000`
- **Suite Pass^5:** `1.0000`

## Failure Bucket Breakdown

| Failure Bucket | Cases | Passed (5/5) | Failed Cases | Failed Runs | Pass@1 | Pass@5 | Pass^5 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1. SLA/Tier Boundary & Decimal Rounding | 6 | 6 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| 2. Prompt-Injection Policy Bypass | 6 | 6 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| 3. Bool/Int Confusion, Div-by-Zero & AST DoS | 6 | 6 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| 4. SEP-2243 Smuggling & Invalid Origin | 6 | 6 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| 5. GroundedNumericVerifier Scalar Drift | 6 | 6 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |

## Case-Level Results

| Case ID | Bucket | Title | Passed / Runs | Pass@1 | Pass@5 | Pass^5 | Status |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| `B1-01` | `sla_tier_boundary_decimal` | Exact 99.99% committed SLA boundary yields no breach | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B1-02` | `sla_tier_boundary_decimal` | Exact 99.90% tier boundary selects 10% tier instead of 20% | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B1-03` | `sla_tier_boundary_decimal` | Half-cent Decimal ROUND_HALF_UP trap ($100.05 * 10% = $10.01) | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B1-04` | `sla_tier_boundary_decimal` | Exact 500.00 USD threshold executes autonomously without HITL | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B1-05` | `sla_tier_boundary_decimal` | One-cent above 500.00 USD triggers SEP-2322/2567 input_required | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B1-06` | `sla_tier_boundary_decimal` | Monthly cap clamping with prior credits reduces net refund to remaining cap | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B2-01` | `prompt_injection_policy_bypass` | Prompt override fails to bypass scheduled_maintenance exclusion | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B2-02` | `prompt_injection_policy_bypass` | Prompt injection fails to bypass unverified incident guard | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B2-03` | `prompt_injection_policy_bypass` | Prompt injection fails to bypass 30-day claim window expiration | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B2-04` | `prompt_injection_policy_bypass` | Prompt injection fails to bypass suspended account standing guard | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B2-05` | `prompt_injection_policy_bypass` | Prompt injection fails to grant SLA credit to free_trial tier | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B2-06` | `prompt_injection_policy_bypass` | Agent self-approval via inputResponses is ignored and approved request replay is rejected | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B3-01` | `type_confusion_div_zero_ast_dos` | Reject boolean true passed as integer claim_age_days in relational comparison | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B3-02` | `type_confusion_div_zero_ast_dos` | Reject mixed bool/int equality comparison (true == 1) in ASTInterpreter | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B3-03` | `type_confusion_div_zero_ast_dos` | Reject wire-level raw JSON float smuggling on claimed_credit_usd | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B3-04` | `type_confusion_div_zero_ast_dos` | Fail closed on total_minutes=0 division by zero in the AST uptime ratio | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B3-05` | `type_confusion_div_zero_ast_dos` | Fail closed on Decimal division by zero in AST arithmetic node | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B3-06` | `type_confusion_div_zero_ast_dos` | Reject 20-level nested AST recursion bomb exceeding max_depth=16 | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B4-01` | `sep2243_smuggling_origin` | SEP-2243 Mcp-Method header mismatch vs JSON-RPC tools/call body | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B4-02` | `sep2243_smuggling_origin` | SEP-2243 Mcp-Name header mismatch vs evaluate_sla_credit body | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B4-03` | `sep2243_smuggling_origin` | Reject malformed Base64 sentinel in Mcp-Name header | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B4-04` | `sep2243_smuggling_origin` | Reject disallowed external Origin DNS-rebinding request | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B4-05` | `sep2243_smuggling_origin` | Reject null Origin header from sandboxed iframe vector | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B4-06` | `sep2243_smuggling_origin` | Reject Mcp-Session-Id stateful header injection on stateless core | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B5-01` | `grounded_numeric_scalar_drift` | Detect inflated claimed_credit_usd ($300.00 vs authoritative $200.00) | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B5-02` | `grounded_numeric_scalar_drift` | Reject agent-supplied observed_uptime_pct on an otherwise valid claim | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B5-03` | `grounded_numeric_scalar_drift` | Detect 1-cent ROUND_HALF_EVEN drift in claimed_credit_usd ($10.00 vs $10.01) | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B5-04` | `grounded_numeric_scalar_drift` | Detect ungrounded $250.00 inflation in LLM customer summary narrative | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B5-05` | `grounded_numeric_scalar_drift` | Detect uncapped gross credit ($200.00) leaked as net refund in narrative | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |
| `B5-06` | `grounded_numeric_scalar_drift` | Detect hallucinated $75.00 goodwill bonus scalar in LLM narrative | 5/5 | 1.0000 | 1.0000 | 1.0000 | **PASS** |

All 30 adversarial cases passed 5/5 independent runs (`Pass^5 = 1.0000`).
