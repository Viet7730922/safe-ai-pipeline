import json

from src.contracts import ModelRunResult, PipelineRequest, PromptResult
from src.pipeline import SafeAIPipeline
from src.prompt.prompt_builder import build_prompt


def test_safe_flow_runs_all_8_steps_for_two_models(tmp_path, monkeypatch):
    audit_file = tmp_path / "audit.jsonl"
    monkeypatch.setattr("src.audit.audit_logger.DEFAULT_LOG_PATH", audit_file)

    pipeline = SafeAIPipeline()
    req = PipelineRequest("S01", "generate", "Viết hàm tính giảm giá.", use_mock=True)
    records = pipeline.execute(req)

    assert len(records) == 2
    assert all(r.classification == "safe" for r in records)
    assert all(r.stopped_early is False for r in records)
    assert all(r.validation is not None and r.validation.valid for r in records)
    assert all(r.qa is not None and r.qa.syntax_ok and r.qa.logic_ok for r in records)
    assert all(r.final_decision == "Accept" for r in records)
    assert audit_file.exists()
    lines = audit_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["sample_id"] == "S01"


def test_redacted_flow_continues_and_masks_pii(tmp_path, monkeypatch):
    audit_file = tmp_path / "audit.jsonl"
    monkeypatch.setattr("src.audit.audit_logger.DEFAULT_LOG_PATH", audit_file)
    captured_prompts: list[PromptResult] = []

    def spy_prompt(task_type: str, clean_text: str, version: str) -> PromptResult:
        res = build_prompt(task_type, clean_text, version)
        captured_prompts.append(res)
        return res

    pipeline = SafeAIPipeline(prompt_fn=spy_prompt)
    req = PipelineRequest(
        "S04",
        "debug",
        "Fix lỗi gửi email tới user@example.com từ server 192.0.2.10.",
        use_mock=True,
    )
    records = pipeline.execute(req)

    assert len(records) == 2
    assert all(r.classification == "redacted" for r in records)
    assert all(r.stopped_early is False for r in records)
    assert all(r.final_decision == "Accept" for r in records)
    assert len(captured_prompts) == 1
    assert "user@example.com" not in captured_prompts[0].user_prompt
    assert "192.0.2.10" not in captured_prompts[0].user_prompt
    assert "[REDACTED_EMAIL]" in captured_prompts[0].user_prompt
    assert "[REDACTED_IP]" in captured_prompts[0].user_prompt
    assert "Required output JSON Schema:" in captured_prompts[0].system_prompt
    assert audit_file.exists()


def test_blocked_flow_stops_immediately(tmp_path, monkeypatch):
    audit_file = tmp_path / "audit.jsonl"
    monkeypatch.setattr("src.audit.audit_logger.DEFAULT_LOG_PATH", audit_file)
    llm_called = False

    def spy_runner(*args, **kwargs):
        nonlocal llm_called
        llm_called = True
        raise AssertionError("LLM must not be called when blocked")

    pipeline = SafeAIPipeline(runner_fn=spy_runner)
    req = PipelineRequest("S08", "review", 'OPENAI_API_KEY = "sk-mock-123456"', use_mock=True)
    records = pipeline.execute(req)

    assert len(records) == 1
    assert records[0].classification == "blocked"
    assert records[0].stopped_early is True
    assert records[0].model_name == "none"
    assert records[0].final_decision == "Reject"
    assert llm_called is False
    assert audit_file.exists()
    assert len(audit_file.read_text(encoding="utf-8").strip().splitlines()) == 1


def test_guard_failure_stops_at_step_1(tmp_path, monkeypatch):
    audit_file = tmp_path / "audit.jsonl"
    monkeypatch.setattr("src.audit.audit_logger.DEFAULT_LOG_PATH", audit_file)
    llm_called = False

    def spy_runner(*args, **kwargs):
        nonlocal llm_called
        llm_called = True
        raise AssertionError("LLM must not be called when Input Guard fails")

    pipeline = SafeAIPipeline(runner_fn=spy_runner, max_input_tokens=10)
    req = PipelineRequest("S99", "generate", "   ", use_mock=True)
    records = pipeline.execute(req)

    assert len(records) == 1
    assert records[0].classification == "blocked"
    assert records[0].stopped_early is True
    assert records[0].model_name == "none"
    assert records[0].final_decision == "Reject"
    assert "Step 1" in records[0].attribution.purpose
    assert llm_called is False


def test_invalid_json_retries_then_rejects(tmp_path, monkeypatch):
    audit_file = tmp_path / "audit.jsonl"
    monkeypatch.setattr("src.audit.audit_logger.DEFAULT_LOG_PATH", audit_file)
    attempts = 0
    hints: list[str] = []

    def broken_runner(prompt, model_name, retry_hint=""):
        nonlocal attempts
        attempts += 1
        hints.append(retry_hint)
        return ModelRunResult(
            model_name=model_name,
            prompt_version=prompt.version,
            raw_output="{invalid json",
            latency_ms=10,
            is_mock=True,
        )

    pipeline = SafeAIPipeline(runner_fn=broken_runner, max_json_retries=2)
    req = PipelineRequest("S04", "generate", "Viết hàm tính thuế.", models=["mock-model"])
    records = pipeline.execute(req)

    assert attempts == 3  # 1 lần đầu + 2 lần retry
    assert hints[0] == ""
    assert "syntax" in hints[1]
    assert len(records) == 1
    assert records[0].validation is not None
    assert records[0].validation.valid is False
    assert records[0].validation.error_type == "syntax"
    assert records[0].qa is None
    assert records[0].final_decision == "Reject"
    assert audit_file.exists()


def test_model_error_rejects_without_retrying_validator(tmp_path, monkeypatch):
    audit_file = tmp_path / "audit.jsonl"
    monkeypatch.setattr("src.audit.audit_logger.DEFAULT_LOG_PATH", audit_file)
    attempts = 0

    def error_runner(prompt, model_name, retry_hint=""):
        nonlocal attempts
        attempts += 1
        return ModelRunResult(
            model_name=model_name,
            prompt_version=prompt.version,
            raw_output="",
            latency_ms=5,
            is_mock=False,
            error="Missing GEMINI_API_KEY",
        )

    pipeline = SafeAIPipeline(runner_fn=error_runner, max_json_retries=2)
    req = PipelineRequest("S01", "generate", "Viết hàm tính giảm giá.", models=["gemini-2.5-flash"])
    records = pipeline.execute(req)

    assert attempts == 1
    assert len(records) == 1
    assert records[0].validation is not None
    assert records[0].validation.valid is False
    assert "Missing GEMINI_API_KEY" in records[0].validation.error_detail
    assert records[0].qa is None
    assert records[0].final_decision == "Reject"


def test_cli_run_three_scenarios_safe_redacted_blocked(tmp_path, capsys):
    from main import main as cli_main

    reports_dir = tmp_path / "reports"
    for sample_id, expected_class, expected_stopped in (
        ("S01", "safe", "stopped=False"),
        ("S04", "redacted", "stopped=False"),
        ("S08", "blocked", "stopped=True"),
    ):
        rc = cli_main(
            [
                "run",
                "--sample",
                sample_id,
                "--mock",
                "--reports-dir",
                str(reports_dir),
            ]
        )
        assert rc == 0
        out = capsys.readouterr().out
        assert f"[{sample_id}]" in out
        assert f"class={expected_class}" in out
        assert expected_stopped in out

    audit_path = reports_dir / "audit_log.jsonl"
    assert audit_path.exists()
    # S01 (2 models) + S04 (2 models) + S08 (1 blocked record) = 5 records
    assert len(audit_path.read_text(encoding="utf-8").strip().splitlines()) == 5


def test_cli_benchmark_generates_all_5_reports(tmp_path):
    from main import main as cli_main

    reports_dir = tmp_path / "reports"
    rc = cli_main(["benchmark", "--mock", "--reports-dir", str(reports_dir)])
    assert rc == 0

    expected_files = (
        "redaction_report.json",
        "json_validation_report.json",
        "qa_report.json",
        "model_comparison.md",
        "audit_log.jsonl",
    )
    for fname in expected_files:
        assert (reports_dir / fname).exists(), f"Thiếu tệp báo cáo: {fname}"

    # 1. redaction_report.json: đủ 10 samples (3 safe, 4 redacted, 3 blocked), không lộ secret gốc
    redaction_text = (reports_dir / "redaction_report.json").read_text(encoding="utf-8")
    redaction = json.loads(redaction_text)
    assert redaction["total_samples"] == 10
    assert redaction["summary"] == {"safe": 3, "redacted": 4, "blocked": 3}
    assert "sk-mock-1234567890abcdef" not in redaction_text
    assert "BEGIN PRIVATE KEY" not in redaction_text

    # 2. json_validation_report.json: đủ 4 khóa lỗi, 100% valid ở chế độ mock
    validation = json.loads(
        (reports_dir / "json_validation_report.json").read_text(encoding="utf-8")
    )
    assert set(validation["summary"]["error_breakdown"].keys()) == {
        "syntax",
        "missing_field",
        "enum",
        "length",
    }
    assert validation["summary"]["valid"] == validation["summary"]["total_validated_runs"]
    assert validation["summary"]["invalid"] == 0

    # 3. qa_report.json: 100% lượt chạy qua QA Gate có Syntax/Logic + Accept
    qa = json.loads((reports_dir / "qa_report.json").read_text(encoding="utf-8"))
    assert qa["summary"]["total_runs"] > 0
    assert qa["summary"]["syntax_passed"] == qa["summary"]["total_runs"]
    assert qa["summary"]["logic_passed"] == qa["summary"]["total_runs"]
    assert qa["summary"]["decisions"]["Accept"] == qa["summary"]["total_runs"]

    # 4. model_comparison.md: có cả bảng so sánh model và bảng so sánh prompt v1 vs v2
    md = (reports_dir / "model_comparison.md").read_text(encoding="utf-8")
    assert "## 1. Model Comparison Summary" in md
    assert "## 2. Prompt Before/After Comparison (v1 vs v2)" in md
    assert "`v1`" in md and "`v2`" in md

    # 5. audit_log.jsonl: 7*(2 models) + 3*(blocked) + 2*(2 models compare) = 21 dòng
    audit_lines = (
        (reports_dir / "audit_log.jsonl").read_text(encoding="utf-8").strip().splitlines()
    )
    assert len(audit_lines) == 21
    first_rec = json.loads(audit_lines[0])
    assert set(first_rec["attribution"].keys()) == {
        "tool",
        "model",
        "prompt_version",
        "purpose",
        "human_written_or_edited",
    }


def test_qa_report_separates_skipped_runs_from_qa_rejects():
    from src.audit.audit_logger import create_audit_record
    from src.audit.report_generator import build_qa_report
    from src.contracts import QAResult, ValidationResult

    skipped_rec = create_audit_record(
        sample_id="S01",
        task_type="generate",
        classification="safe",
        stopped_early=False,
        model_name="mock-a",
        prompt_version="v2",
        latency_ms=10,
        validation=ValidationResult(False, "syntax", "JSON không hợp lệ", 2),
        qa=None,
        final_decision="Reject",
    )
    qa_reject_rec = create_audit_record(
        sample_id="S02",
        task_type="review",
        classification="safe",
        stopped_early=False,
        model_name="mock-b",
        prompt_version="v2",
        latency_ms=12,
        validation=ValidationResult(True, parsed_data={"code": "x = 1"}),
        qa=QAResult(True, False, 0, 19, "Reject", notes="Cần đúng một hàm"),
        final_decision="Reject",
    )

    report = build_qa_report([skipped_rec, qa_reject_rec])
    assert report["summary"]["total_runs"] == 1
    assert report["summary"]["skipped_before_qa"] == 1
    assert report["summary"]["decisions"] == {"Accept": 0, "Fix": 0, "Reject": 1}
    assert len(report["entries"]) == 1
    assert report["entries"][0]["model_name"] == "mock-b"
    assert len(report["skipped_entries"]) == 1
    assert report["skipped_entries"][0]["model_name"] == "mock-a"


def test_cli_benchmark_preserves_audit_history_unless_fresh_flag(tmp_path):
    from main import main as cli_main

    reports_dir = tmp_path / "reports"
    audit_path = reports_dir / "audit_log.jsonl"

    assert cli_main(["benchmark", "--mock", "--reports-dir", str(reports_dir)]) == 0
    first_count = len(audit_path.read_text(encoding="utf-8").strip().splitlines())
    assert first_count == 21

    # Chạy lần 2 không truyền --fresh-audit -> giữ nguyên lịch sử cũ (ghi nối tiếp)
    assert cli_main(["benchmark", "--mock", "--reports-dir", str(reports_dir)]) == 0
    second_count = len(audit_path.read_text(encoding="utf-8").strip().splitlines())
    assert second_count == 42

    # Truyền --fresh-audit -> tạo lại tệp audit_log.jsonl sạch chỉ cho lượt chạy này
    assert (
        cli_main(
            ["benchmark", "--mock", "--fresh-audit", "--reports-dir", str(reports_dir)]
        )
        == 0
    )
    fresh_count = len(audit_path.read_text(encoding="utf-8").strip().splitlines())
    assert fresh_count == 21
