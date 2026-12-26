"""Compare v1/v2 on S01. Use --mock for an offline smoke test."""

import argparse
import json
import os

from dotenv import load_dotenv

from src.guard.input_guard import check_input
from src.prompt.prompt_builder import ROOT, build_prompt
from src.qa.qa_gate import qa_gate
from src.redact.classifier_redactor import classify_and_redact
from src.runner.model_runner import run_model


def compare(use_mock: bool):
    from src.validator.schema_validator import validate_response

    load_dotenv(ROOT / ".env")
    raw = (ROOT / "samples" / "S01_safe_generate.txt").read_text(encoding="utf-8")
    guard = check_input(raw)
    if not guard.passed:
        raise ValueError("S01 failed input guard")
    cleaned = classify_and_redact("S01", raw, guard)
    if cleaned.should_stop or cleaned.classification == "blocked":
        raise ValueError("S01 blocked")
    models = [os.getenv("PRIMARY_MODEL", "gemini-2.5-flash"),
              os.getenv("SECONDARY_MODEL", "qwen3.5:4b")]
    for version in ("v1", "v2"):
        prompt = build_prompt("generate", cleaned.clean_text, version)
        for model in models:
            run = run_model(prompt, model, use_mock=use_mock)
            validation = validate_response(run.raw_output)
            qa = qa_gate(validation.parsed_data, prompt.task_type) if validation.valid else None
            yield {
                "sample": "S01", "model": model, "version": version, "mock": run.is_mock,
                "latency_ms": run.latency_ms, "input_tokens": run.input_tokens,
                "output_tokens": run.output_tokens, "error": run.error,
                "json_valid": validation.valid, "decision": qa.decision if qa else "Reject",
                "passed": qa.tests_passed if qa else 0, "total": qa.tests_total if qa else 0,
            }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--mock", action="store_true", help="Run offline with a fixed response")
    mode.add_argument("--live", action="store_true", help="Make four real model requests")
    for row in compare(parser.parse_args().mock):
        print(json.dumps(row))
