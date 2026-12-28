# Model & Prompt Comparison Report

- **Generated at (UTC):** `2026-12-28T01:45:07.897370+00:00`
- **Execution Mode:** `Live LLM`
- **Total Samples Processed:** `10` (safe: `3`, redacted: `4`, blocked: `3`)

## 1. Model Comparison Summary

| Model | Runs | JSON Valid | QA Accept | QA Fix | Reject | Avg Latency (ms) | Avg Input Tokens | Avg Output Tokens |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `gemini-3.1-flash-lite` | 7 | 7/7 (100.0%) | 7 | 0 | 0 | 2634.4 | 1046.9 | 452.7 |
| `gemini-3.5-flash-lite` | 7 | 7/7 (100.0%) | 7 | 0 | 0 | 3545.9 | 1046.9 | 477.7 |

## 2. Prompt Before/After Comparison (v1 vs v2)

| Sample | Prompt Version | Model | JSON Valid | QA Tests | Decision | Latency (ms) | Tokens (in/out) |
| --- | --- | --- | --- | --- | --- | ---: | ---: |
| `S01` | `v1` | `gemini-3.1-flash-lite` | PASS | 0/19 | **Reject** | 2094 | 437/437 |
| `S01` | `v1` | `gemini-3.5-flash-lite` | PASS | 0/19 | **Reject** | 4456 | 437/664 |
| `S01` | `v2` | `gemini-3.1-flash-lite` | PASS | 19/19 | **Accept** | 1855 | 1062/376 |
| `S01` | `v2` | `gemini-3.5-flash-lite` | PASS | 19/19 | **Accept** | 3788 | 1062/395 |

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
| `S04` | `review` | `redacted` | `False` | `gemini-3.5-flash-lite` | `v2` | **Accept** |
| `S05` | `debug` | `redacted` | `False` | `gemini-3.1-flash-lite` | `v2` | **Accept** |
| `S05` | `debug` | `redacted` | `False` | `gemini-3.5-flash-lite` | `v2` | **Accept** |
| `S06` | `debug` | `redacted` | `False` | `gemini-3.1-flash-lite` | `v2` | **Accept** |
| `S06` | `debug` | `redacted` | `False` | `gemini-3.5-flash-lite` | `v2` | **Accept** |
| `S07` | `review` | `redacted` | `False` | `gemini-3.1-flash-lite` | `v2` | **Accept** |
| `S07` | `review` | `redacted` | `False` | `gemini-3.5-flash-lite` | `v2` | **Accept** |
| `S08` | `debug` | `blocked` | `True` | `none` | `v2` | **Reject** |
| `S09` | `review` | `blocked` | `True` | `none` | `v2` | **Reject** |
| `S10` | `review` | `blocked` | `True` | `none` | `v2` | **Reject** |
