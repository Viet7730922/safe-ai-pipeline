"""TV2 tests. No API credentials or running models required."""

import json
from functools import partial
from unittest.mock import Mock

import pytest
import requests

from src.contracts import PipelineRequest
from src.guard.input_guard import check_input
from src.pipeline import SafeAIPipeline
from src.prompt import prompt_builder as builder
from src.qa.qa_gate import evaluate_code, qa_gate
from src.redact.classifier_redactor import classify_and_redact
from src.runner import model_runner as runner


@pytest.fixture(autouse=True)
def http(monkeypatch):
    post = Mock(side_effect=AssertionError("Unexpected HTTP request"))
    monkeypatch.setattr(requests, "post", post)
    monkeypatch.setattr(runner, "load_dotenv", lambda path: None)
    monkeypatch.setenv("GEMINI_API_KEY", "dummy")
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://localhost:11434/")
    return post


@pytest.mark.parametrize("task", ["generate", "debug", "review"])
@pytest.mark.parametrize("version", ["v1", "v2"])
def test_templates_and_mock(task, version, http):
    clean = "Review [REDACTED_EMAIL] and {code}"
    prompt = builder.build_prompt(task, clean, version)
    assert prompt.template_id == f"{task}_{version}"
    assert prompt.task_type == task and prompt.version == version
    assert prompt.user_prompt == clean and clean not in prompt.system_prompt
    assert all(label in prompt.system_prompt for label in ("Role:", "Context:", "Task:"))
    schema = json.loads(builder.SCHEMA_PATH.read_text(encoding="utf-8"))
    assert (json.dumps(schema) in prompt.system_prompt) == (version == "v2")
    assert ("QA compatibility is mandatory" in prompt.system_prompt) == (version == "v2")
    if version == "v2":
        assert ".split()" in prompt.system_prompt and "try/except" in prompt.system_prompt
        assert "18% is 0.18" in prompt.system_prompt
        assert "order_amount - discount_amount" in prompt.system_prompt
    result = runner.run_model(prompt, "offline", use_mock=True)
    http.assert_not_called()
    assert result.is_mock and not result.error and result.prompt_version == version
    data = json.loads(result.raw_output)
    assert set(data) == set(schema["required"]) and data["task"] == task
    qa = evaluate_code(data["code"])
    assert qa.decision == "Accept" and qa.tests_passed == qa.tests_total > 0


@pytest.mark.parametrize("task,text,version", [
    ("../generate", "x", "v1"), ("debug", "x", "../v2"), ("generate", "  ", "v1"),
])
def test_bad_input(task, text, version):
    with pytest.raises(ValueError):
        builder.build_prompt(task, text, version)


def test_invalid_template(tmp_path, monkeypatch):
    monkeypatch.setattr(builder, "PROMPT_DIR", tmp_path)
    with pytest.raises(FileNotFoundError):
        builder.build_prompt("debug", "x")
    path = tmp_path / "debug_v2.yaml"
    path.write_text("version: v1", encoding="utf-8")
    with pytest.raises(ValueError, match="metadata"):
        builder.build_prompt("debug", "x")
    path.write_text("template_id: debug\ntask_type: debug\nversion: v2", encoding="utf-8")
    with pytest.raises(ValueError, match="role"):
        builder.build_prompt("debug", "x")


@pytest.mark.parametrize("model", ["gemini-test", "qwen3.5:4b"])
def test_provider_request_and_metrics(model, http):
    prompt = builder.build_prompt("debug", "clean input")
    raw = '{"task": "debug"}'
    gemini = model.startswith("gemini-")
    body = {
        "candidates": [{"content": {"parts": [{"text": raw}]}}],
        "usageMetadata": {"promptTokenCount": 21, "candidatesTokenCount": 9},
    } if gemini else {
        "message": {"content": raw}, "prompt_eval_count": 21, "eval_count": 9,
    }
    http.side_effect = None
    http.return_value.status_code = 200
    http.return_value.json.return_value = body
    result = runner.run_model(prompt, model, "Fix decision")
    assert result.raw_output == raw and not result.error and not result.is_mock
    assert (result.input_tokens, result.output_tokens) == (21, 9)
    assert result.model_name == model and result.latency_ms >= 0
    http.assert_called_once()
    url = http.call_args.args[0]
    options = http.call_args.kwargs
    payload = options["json"]
    assert options["timeout"] and not options["allow_redirects"]
    if gemini:
        assert url.endswith("/gemini-test:generateContent")
        assert options["headers"]["x-goog-api-key"] == "dummy"
        assert "dummy" not in url
        assert options["timeout"] == (10, 120)
        assert payload["generationConfig"]["responseMimeType"] == "application/json"
        assert "temperature" not in payload["generationConfig"]
        system = payload["systemInstruction"]["parts"][0]["text"]
        user = payload["contents"][0]["parts"][0]["text"]
    else:
        assert url == "http://localhost:11434/api/chat"
        assert payload["model"] == model and payload["stream"] is False
        assert options["timeout"] == (10, 600)
        assert payload["think"] is False
        assert payload["options"]["num_predict"] == 2048
        system, user = [msg["content"] for msg in payload["messages"]]
    assert "Fix decision" in system and "Fix decision" not in prompt.system_prompt
    assert user == prompt.user_prompt


def test_missing_key(monkeypatch, http):
    monkeypatch.delenv("GEMINI_API_KEY")
    result = runner.run_model(builder.build_prompt("review", "x"), "gemini-test")
    assert result.error and not result.raw_output
    http.assert_not_called()


@pytest.mark.parametrize("failure", ["timeout", "connection", "http", "empty", "malformed"])
def test_failure_does_not_leak_details(failure, http):
    http.side_effect = None
    http.return_value.status_code = 429 if failure == "http" else 200
    http.return_value.json.return_value = {} if failure == "malformed" else {"message": {"content": ""}}
    if failure == "timeout":
        http.side_effect = requests.Timeout("private-detail")
    if failure == "connection":
        http.side_effect = requests.ConnectionError("private-detail")
    result = runner.run_model(builder.build_prompt("debug", "x"), "qwen3.5:4b")
    assert result.error and "private-detail" not in result.error
    assert not result.raw_output and not result.is_mock


def test_redaction_and_blocked_pipeline(monkeypatch, http):
    monkeypatch.setattr("src.pipeline.append_audit_log", lambda record: None)
    build = Mock(wraps=builder.build_prompt)
    run = Mock(wraps=partial(runner.run_model, use_mock=True))
    pipeline = SafeAIPipeline(guard_fn=check_input, redact_fn=classify_and_redact,
                              prompt_fn=build, runner_fn=run, qa_fn=qa_gate)
    samples = builder.ROOT / "samples"
    for path in sorted(samples.glob("S*_blocked_*.txt")):
        req = PipelineRequest(path.stem, "debug", path.read_text(encoding="utf-8"))
        assert pipeline.execute(req)[0].stopped_early
    build.assert_not_called()
    run.assert_not_called()
    text = (samples / "S04_redacted_email.txt").read_text(encoding="utf-8")
    req = PipelineRequest("S04", "review", text, models=["gemini-test", "qwen3.5:4b"])
    records = pipeline.execute(req)
    assert len(records) == 2 and all(r.final_decision == "Accept" for r in records)
    assert "[REDACTED_EMAIL]" in build.call_args.args[1]
    assert run.call_count == 2
    http.assert_not_called()


def test_compare_with_team_validator(http):
    from src.runner.compare_prompts import compare

    rows = list(compare(use_mock=True))
    assert len(rows) == 4
    assert [row["version"] for row in rows] == ["v1", "v1", "v2", "v2"]
    assert all(row["mock"] and row["json_valid"] and row["decision"] == "Accept" for row in rows)
    assert all("raw_output" not in row and row["qa_notes"] and not row["failed_cases"] for row in rows)
    http.assert_not_called()


def test_full_benchmark_and_summary(monkeypatch, http):
    from src.runner import compare_prompts as benchmark

    monkeypatch.setenv("PRIMARY_MODEL", "gemini-test")
    monkeypatch.setenv("SECONDARY_MODEL", "qwen3.5:4b")
    run = Mock(wraps=runner.run_model)
    monkeypatch.setattr(benchmark, "run_model", run)
    rows = list(benchmark.compare(use_mock=True, all_samples=True, include_raw=True))
    assert len(rows) == 31
    assert run.call_count == 28
    assert {row["sample"] for row in rows if row["status"] == "blocked"} == {"S08", "S09", "S10"}
    assert all(row["model"] is None and row["decision"] == "Reject" and row["raw_output"] is None
               for row in rows if row["status"] == "blocked")
    assert {row["task"] for row in rows if row["status"] == "evaluated"} == {"generate", "debug", "review"}
    assert all(row["json_valid"] and row["task_matches"] and row["decision"] == "Accept"
               for row in rows if row["status"] == "evaluated")
    report = benchmark.summarize(rows)
    assert len(report["groups"]) == 4
    assert all(g["attempts"] == 7 and g["accept_rate"] == 1 for g in report["groups"])
    assert all(g["mean_input_tokens"] is None and g["mean_response_latency_ms"] is None
               for g in report["groups"])
    prompts = [call.args[0].user_prompt for call in run.call_args_list]
    assert sum("[REDACTED_EMAIL]" in prompt for prompt in prompts) == 8
    assert sum("[REDACTED_IP]" in prompt for prompt in prompts) == 8
    http.assert_not_called()


def test_benchmark_summary_excludes_blocked_and_counts_failures():
    from src.runner.compare_prompts import summarize

    common = {"model": "gemini-test", "version": "v2", "mock": False}
    rows = [
        {**common, "status": "evaluated", "json_valid": True, "decision": "Accept",
         "total": 19, "passed": 19, "latency_ms": 40, "input_tokens": 25, "output_tokens": 10},
        {**common, "status": "model_error", "json_valid": None, "decision": "Reject",
         "total": 0, "passed": 0, "latency_ms": 100, "input_tokens": 0, "output_tokens": 0},
        {"status": "blocked", "sample": "S08"},
    ]
    report = summarize(rows)
    assert report["blocked_samples"] == ["S08"]
    group = report["groups"][0]
    assert group["attempts"] == 2 and group["model_errors"] == 1
    assert group["error_counts"] == {"Unknown model error": 1}
    assert group["json_valid_rate"] == group["accept_rate"] == 0.5
    assert group["qa_case_pass_rate"] == 1
    assert group["mean_response_latency_ms"] == 40
    assert group["mean_input_tokens"] == 25 and group["mean_output_tokens"] == 10


def test_benchmark_rejects_duplicate_model_config(monkeypatch, http):
    from src.runner.compare_prompts import compare

    monkeypatch.setenv("PRIMARY_MODEL", "same-model")
    monkeypatch.setenv("SECONDARY_MODEL", "same-model")
    with pytest.raises(ValueError, match="two distinct"):
        list(compare(use_mock=True))
    http.assert_not_called()


@pytest.mark.parametrize("slot,model", [("primary", "gemini-test"), ("secondary", "qwen3.5:4b")])
def test_single_model_version_diagnostic(monkeypatch, http, slot, model):
    from src.runner import compare_prompts as benchmark

    monkeypatch.setenv("PRIMARY_MODEL", "gemini-test")
    monkeypatch.setenv("SECONDARY_MODEL", "qwen3.5:4b")
    spy = Mock(wraps=runner.run_model)
    monkeypatch.setattr(benchmark, "run_model", spy)
    rows = list(benchmark.compare(use_mock=True, model_slot=slot, prompt_version="v2", include_raw=True))
    assert len(rows) == 1 and rows[0]["model"] == model
    assert rows[0]["version"] == "v2" and rows[0]["json_valid"]
    assert json.loads(rows[0]["raw_output"])["task"] == "generate"
    assert rows[0]["qa_notes"] and not rows[0]["failed_cases"]
    assert spy.call_count == 1
    http.assert_not_called()
