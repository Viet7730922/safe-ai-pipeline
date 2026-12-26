from pathlib import Path
from src.contracts import ModelRunResult, PipelineRequest
from src.pipeline import SafeAIPipeline


def test_safe_flow_runs_two_models(tmp_path, monkeypatch):
    monkeypatch.setattr("src.audit.audit_logger.DEFAULT_LOG_PATH", tmp_path / "audit.jsonl")
    pipeline = SafeAIPipeline()
    req = PipelineRequest("S01", "generate", "Viết hàm tính giảm giá.")
    records = pipeline.execute(req)

    assert len(records) == 2
    assert all(r.classification == "safe" for r in records)
    assert all(r.stopped_early is False for r in records)
    assert all(r.final_decision == "Accept" for r in records)


def test_redacted_flow_continues(tmp_path, monkeypatch):
    monkeypatch.setattr("src.audit.audit_logger.DEFAULT_LOG_PATH", tmp_path / "audit.jsonl")
    pipeline = SafeAIPipeline()
    req = PipelineRequest("S02", "debug", "Fix API với key sk-mock-123456.")
    records = pipeline.execute(req)

    assert len(records) == 2
    assert all(r.classification == "redacted" for r in records)
    assert all(r.stopped_early is False for r in records)


def test_blocked_flow_stops_immediately(tmp_path, monkeypatch):
    monkeypatch.setattr("src.audit.audit_logger.DEFAULT_LOG_PATH", tmp_path / "audit.jsonl")
    llm_called = False

    def spy_runner(*args, **kwargs):
        nonlocal llm_called
        llm_called = True
        raise AssertionError("LLM must not be called when blocked")

    pipeline = SafeAIPipeline(runner_fn=spy_runner)
    req = PipelineRequest("S03", "review", "Đây là PROD_DB_PASSWORD confidential.")
    records = pipeline.execute(req)

    assert len(records) == 1
    assert records[0].classification == "blocked"
    assert records[0].stopped_early is True
    assert records[0].model_name == "none"
    assert records[0].final_decision == "Reject"
    assert llm_called is False


def test_invalid_json_retries_then_rejects(tmp_path, monkeypatch):
    monkeypatch.setattr("src.audit.audit_logger.DEFAULT_LOG_PATH", tmp_path / "audit.jsonl")
    attempts = 0

    def broken_runner(prompt, model_name, retry_hint=""):
        nonlocal attempts
        attempts += 1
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
    assert len(records) == 1
    assert records[0].validation is not None
    assert records[0].validation.valid is False
    assert records[0].qa is None
    assert records[0].final_decision == "Reject"