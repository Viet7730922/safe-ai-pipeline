# Model & Prompt Comparison Report

- **Generated at:** `2026-12-28T13:16:13+07:00`
- **Execution Mode:** `Live LLM`
- **Total Samples Processed:** `10` (safe: `3`, redacted: `4`, blocked: `3`)

## 1. Model Comparison Summary

| Model | Runs | JSON Valid | QA Accept | QA Fix | Reject | Avg Latency (ms) | Avg Input Tokens | Avg Output Tokens |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `gemini-3.1-flash-lite` | 7 | 6/7 (85.7%) | 5 | 0 | 2 | 20885.0 | 909.6 | 371.3 |
| `gemini-3.5-flash-lite` | 7 | 6/7 (85.7%) | 6 | 0 | 1 | 2257.7 | 896.0 | 390.6 |

## 2. Prompt Before/After Comparison (v1 vs v2)

| Sample | Prompt Version | Model | JSON Valid | QA Tests | Decision | Latency (ms) | Tokens (in/out) |
| --- | --- | --- | --- | --- | --- | ---: | ---: |
| `S01` | `v1` | `gemini-3.1-flash-lite` | PASS | 0/19 | **Reject** | 13612 | 437/443 |
| `S01` | `v1` | `gemini-3.5-flash-lite` | PASS | 0/19 | **Reject** | 2876 | 437/752 |
| `S01` | `v2` | `gemini-3.1-flash-lite` | PASS | 19/19 | **Accept** | 6097 | 1062/399 |
| `S01` | `v2` | `gemini-3.5-flash-lite` | PASS | 19/19 | **Accept** | 1774 | 1062/400 |

## 3. Per-Sample Pipeline Outcomes

| Sample | Task | Classification | Stopped Early | Model | Prompt | Decision |
| --- | --- | --- | --- | --- | --- | --- |
| `S01` | `generate` | `safe` | `False` | `gemini-3.1-flash-lite` | `v2` | **Accept** |
| `S01` | `generate` | `safe` | `False` | `gemini-3.5-flash-lite` | `v2` | **Accept** |
| `S02` | `review` | `safe` | `False` | `gemini-3.1-flash-lite` | `v2` | **Accept** |
| `S02` | `review` | `safe` | `False` | `gemini-3.5-flash-lite` | `v2` | **Accept** |
| `S03` | `debug` | `safe` | `False` | `gemini-3.1-flash-lite` | `v2` | **Accept** |
| `S03` | `debug` | `safe` | `False` | `gemini-3.5-flash-lite` | `v2` | **Accept** |
| `S04` | `review` | `redacted` | `False` | `gemini-3.1-flash-lite` | `v2` | **Accept** |
| `S04` | `review` | `redacted` | `False` | `gemini-3.5-flash-lite` | `v2` | **Reject** |
| `S05` | `debug` | `redacted` | `False` | `gemini-3.1-flash-lite` | `v2` | **Reject** |
| `S05` | `debug` | `redacted` | `False` | `gemini-3.5-flash-lite` | `v2` | **Accept** |
| `S06` | `debug` | `redacted` | `False` | `gemini-3.1-flash-lite` | `v2` | **Reject** |
| `S06` | `debug` | `redacted` | `False` | `gemini-3.5-flash-lite` | `v2` | **Accept** |
| `S07` | `review` | `redacted` | `False` | `gemini-3.1-flash-lite` | `v2` | **Accept** |
| `S07` | `review` | `redacted` | `False` | `gemini-3.5-flash-lite` | `v2` | **Accept** |
| `S08` | `debug` | `blocked` | `True` | `none` | `v2` | **Reject** |
| `S09` | `review` | `blocked` | `True` | `none` | `v2` | **Reject** |
| `S10` | `review` | `blocked` | `True` | `none` | `v2` | **Reject** |
