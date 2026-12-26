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
