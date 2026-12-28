"""Bước 8 (TV4): Tự động tổng hợp và xuất bộ 5 tệp evidence vào thư mục reports/."""

from collections import defaultdict
from datetime import datetime
import json
from pathlib import Path
from typing import Any, Optional

from src.contracts import AuditRecord, ModelRunResult, RedactResult
from src.pipeline import PipelineExecutionDetail
from src.redact.classifier_redactor import save_redaction_report

DEFAULT_REPORTS_DIR = Path("reports")


def build_json_validation_report(records: list[AuditRecord]) -> dict[str, Any]:
    """Tổng hợp kết quả Bước 6 (Structured Output & JSON Schema Validation)."""
    error_breakdown = {
        "syntax": 0,
        "missing_field": 0,
        "enum": 0,
        "length": 0,
    }
    valid_count = 0
    invalid_count = 0
    total_retries = 0
    entries: list[dict[str, Any]] = []

    for rec in records:
        if rec.stopped_early or rec.validation is None:
            continue
        val = rec.validation
        total_retries += val.retry_count
        if val.valid:
            valid_count += 1
        else:
            invalid_count += 1
            if val.error_type in error_breakdown:
                error_breakdown[val.error_type] += 1

        entries.append(
            {
                "run_id": rec.run_id,
                "sample_id": rec.sample_id,
                "task_type": rec.task_type,
                "model_name": rec.model_name,
                "prompt_version": rec.prompt_version,
                "valid": val.valid,
                "error_type": val.error_type,
                "error_detail": val.error_detail,
                "retry_count": val.retry_count,
                "final_decision": rec.final_decision,
            }
        )

    total_validated = valid_count + invalid_count
    pass_rate = round((valid_count / total_validated) * 100, 2) if total_validated else 0.0

    return {
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "summary": {
            "total_validated_runs": total_validated,
            "valid": valid_count,
            "invalid": invalid_count,
            "pass_rate_pct": pass_rate,
            "total_retries": total_retries,
            "error_breakdown": error_breakdown,
        },
        "entries": entries,
    }


def build_qa_report(records: list[AuditRecord]) -> dict[str, Any]:
    """Tổng hợp kết quả Bước 7 (QA/QC Gate: Syntax, Logic, Accept/Fix/Reject).

    Chỉ thống kê quyết định QA (Accept/Fix/Reject) cho các lượt thực sự qua QA Gate
    (`rec.qa is not None`). Các lượt lỗi JSON/Model trước QA được tách riêng vào
    `skipped_before_qa` và `skipped_entries`.
    """
    decisions = {"Accept": 0, "Fix": 0, "Reject": 0}
    syntax_passed = 0
    logic_passed = 0
    entries: list[dict[str, Any]] = []
    skipped_entries: list[dict[str, Any]] = []

    for rec in records:
        if rec.stopped_early:
            continue

        qa = rec.qa
        if qa is None:
            skipped_entries.append(
                {
                    "run_id": rec.run_id,
                    "sample_id": rec.sample_id,
                    "task_type": rec.task_type,
                    "classification": rec.classification,
                    "model_name": rec.model_name,
                    "prompt_version": rec.prompt_version,
                    "final_decision": rec.final_decision,
                    "reason": (
                        f"Bỏ qua QA Gate do lỗi JSON/Model: {rec.validation.error_detail}"
                        if rec.validation is not None
                        else "Bỏ qua QA Gate"
                    ),
                }
            )
            continue

        if qa.decision in decisions:
            decisions[qa.decision] += 1
        if qa.syntax_ok:
            syntax_passed += 1
        if qa.logic_ok:
            logic_passed += 1

        entries.append(
            {
                "run_id": rec.run_id,
                "sample_id": rec.sample_id,
                "task_type": rec.task_type,
                "classification": rec.classification,
                "model_name": rec.model_name,
                "prompt_version": rec.prompt_version,
                "syntax_ok": qa.syntax_ok,
                "logic_ok": qa.logic_ok,
                "tests_passed": qa.tests_passed,
                "tests_total": qa.tests_total,
                "failed_cases": list(qa.failed_cases),
                "decision": qa.decision,
                "notes": qa.notes,
            }
        )

    return {
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "summary": {
            "total_runs": len(entries),
            "skipped_before_qa": len(skipped_entries),
            "syntax_passed": syntax_passed,
            "logic_passed": logic_passed,
            "decisions": decisions,
        },
        "entries": entries,
        "skipped_entries": skipped_entries,
    }


def _collect_token_metrics(
    details: list[PipelineExecutionDetail],
) -> dict[tuple[str, str, str], ModelRunResult]:
    """Ánh xạ (sample_id, model_name, prompt_version) -> ModelRunResult cuối cùng."""
    mapping: dict[tuple[str, str, str], ModelRunResult] = {}
    for detail in details:
        for mres in detail.model_results:
            mapping[(detail.request.sample_id, mres.model_name, mres.prompt_version)] = mres
    return mapping


def build_model_comparison_markdown(
    main_details: list[PipelineExecutionDetail],
    prompt_compare_details: Optional[list[PipelineExecutionDetail]] = None,
) -> str:
    """Tạo báo cáo Markdown so sánh ≥ 2 LLM models và prompt before/after (v1 vs v2)."""
    main_records = [rec for d in main_details for rec in d.records]
    token_map = _collect_token_metrics(main_details)

    class_counts = {"safe": 0, "redacted": 0, "blocked": 0}
    for d in main_details:
        if d.redact_result and d.redact_result.classification in class_counts:
            class_counts[d.redact_result.classification] += 1

    model_groups: dict[str, list[AuditRecord]] = defaultdict(list)
    for rec in main_records:
        if not rec.stopped_early and rec.model_name != "none":
            model_groups[rec.model_name].append(rec)

    is_mock_run = any(
        mres.is_mock for d in main_details for mres in d.model_results
    )
    mode_label = "Mock (Offline)" if is_mock_run else "Live LLM"

    lines: list[str] = [
        "# Model & Prompt Comparison Report",
        "",
        f"- **Generated at:** `{datetime.now().astimezone().isoformat(timespec='seconds')}`",
        f"- **Execution Mode:** `{mode_label}`",
        f"- **Total Samples Processed:** `{len(main_details)}` "
        f"(safe: `{class_counts['safe']}`, redacted: `{class_counts['redacted']}`, "
        f"blocked: `{class_counts['blocked']}`)",
        "",
        "## 1. Model Comparison Summary",
        "",
        "| Model | Runs | JSON Valid | QA Accept | QA Fix | Reject | Avg Latency (ms) | Avg Input Tokens | Avg Output Tokens |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]

    if not model_groups:
        lines.append("| *(no model runs)* | 0 | 0% | 0 | 0 | 0 | 0 | 0 | 0 |")
    else:
        for model_name, recs in model_groups.items():
            total = len(recs)
            json_ok = sum(1 for r in recs if r.validation and r.validation.valid)
            accept_cnt = sum(1 for r in recs if r.final_decision == "Accept")
            fix_cnt = sum(1 for r in recs if r.final_decision == "Fix")
            reject_cnt = sum(1 for r in recs if r.final_decision == "Reject")
            avg_lat = round(sum(r.latency_ms for r in recs) / total, 1)

            in_tokens = []
            out_tokens = []
            for r in recs:
                mres = token_map.get((r.sample_id, r.model_name, r.prompt_version))
                if mres is not None:
                    in_tokens.append(mres.input_tokens)
                    out_tokens.append(mres.output_tokens)
            avg_in = round(sum(in_tokens) / len(in_tokens), 1) if in_tokens else 0.0
            avg_out = round(sum(out_tokens) / len(out_tokens), 1) if out_tokens else 0.0
            valid_pct = round((json_ok / total) * 100, 1) if total else 0.0

            lines.append(
                f"| `{model_name}` | {total} | {json_ok}/{total} ({valid_pct}%) "
                f"| {accept_cnt} | {fix_cnt} | {reject_cnt} | {avg_lat} | {avg_in} | {avg_out} |"
            )

    lines.extend(["", "## 2. Prompt Before/After Comparison (v1 vs v2)", ""])
    if not prompt_compare_details:
        lines.append("_Chưa có dữ liệu so sánh prompt v1 vs v2._")
    else:
        compare_token_map = _collect_token_metrics(prompt_compare_details)
        lines.extend(
            [
                "| Sample | Prompt Version | Model | JSON Valid | QA Tests | Decision | Latency (ms) | Tokens (in/out) |",
                "| --- | --- | --- | --- | --- | --- | ---: | ---: |",
            ]
        )
        for detail in prompt_compare_details:
            for rec in detail.records:
                mres = compare_token_map.get((rec.sample_id, rec.model_name, rec.prompt_version))
                json_status = "PASS" if (rec.validation and rec.validation.valid) else "FAIL"
                qa_tests = (
                    f"{rec.qa.tests_passed}/{rec.qa.tests_total}"
                    if rec.qa is not None
                    else "0/0"
                )
                tok_str = (
                    f"{mres.input_tokens}/{mres.output_tokens}"
                    if mres is not None
                    else "0/0"
                )
                lines.append(
                    f"| `{rec.sample_id}` | `{rec.prompt_version}` | `{rec.model_name}` "
                    f"| {json_status} | {qa_tests} | **{rec.final_decision}** "
                    f"| {rec.latency_ms} | {tok_str} |"
                )

    lines.extend(
        [
            "",
            "## 3. Per-Sample Pipeline Outcomes",
            "",
            "| Sample | Task | Classification | Stopped Early | Model | Prompt | Decision |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for rec in main_records:
        lines.append(
            f"| `{rec.sample_id}` | `{rec.task_type}` | `{rec.classification}` "
            f"| `{rec.stopped_early}` | `{rec.model_name}` | `{rec.prompt_version}` "
            f"| **{rec.final_decision}** |"
        )

    lines.append("")
    return "\n".join(lines)


def generate_all_reports(
    main_details: list[PipelineExecutionDetail],
    prompt_compare_details: Optional[list[PipelineExecutionDetail]] = None,
    reports_dir: str | Path = DEFAULT_REPORTS_DIR,
) -> dict[str, Path]:
    """Xuất đồng bộ toàn bộ bộ báo cáo vào thư mục reports/ và trả về bản đồ đường dẫn."""
    out_dir = Path(reports_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    redact_results: list[RedactResult] = [
        d.redact_result for d in main_details if d.redact_result is not None
    ]
    all_records: list[AuditRecord] = [rec for d in main_details for rec in d.records]
    if prompt_compare_details:
        all_records.extend(rec for d in prompt_compare_details for rec in d.records)

    # 1. reports/redaction_report.json
    redaction_path = save_redaction_report(
        redact_results, out_dir / "redaction_report.json"
    )

    # 2. reports/json_validation_report.json
    validation_path = out_dir / "json_validation_report.json"
    validation_report = build_json_validation_report(all_records)
    validation_path.write_text(
        json.dumps(validation_report, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    # 3. reports/qa_report.json
    qa_path = out_dir / "qa_report.json"
    qa_report = build_qa_report(all_records)
    qa_path.write_text(
        json.dumps(qa_report, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    # 4. reports/model_comparison.md
    comparison_path = out_dir / "model_comparison.md"
    comparison_md = build_model_comparison_markdown(
        main_details=main_details,
        prompt_compare_details=prompt_compare_details,
    )
    comparison_path.write_text(comparison_md, encoding="utf-8")

    # 5. reports/audit_log.jsonl (đã được ghi trong quá trình chạy pipeline)
    audit_path = out_dir / "audit_log.jsonl"

    return {
        "redaction_report": redaction_path,
        "json_validation_report": validation_path,
        "qa_report": qa_path,
        "model_comparison": comparison_path,
        "audit_log": audit_path,
    }
