"""Benchmark two models and two prompt versions on approved mock samples."""

import argparse
import json
import os
from collections import Counter
from pathlib import Path
from statistics import mean

from dotenv import load_dotenv

from src.guard.input_guard import check_input
from src.prompt.prompt_builder import ROOT, build_prompt
from src.qa.qa_gate import qa_gate
from src.redact.classifier_redactor import classify_and_redact
from src.runner.model_runner import DEFAULT_GEMINI_MODEL, run_model


def compare(use_mock: bool, all_samples: bool = False,
            model_slot: str | None = None, prompt_version: str | None = None,
            include_raw: bool = False):
    """Yield one row per model/version run, or one row per blocked sample.

    The default is the original four-call S01 smoke benchmark.
    The full benchmark covers the manifest (28 model calls if all seven
    eligible samples pass Guard/Redact). Each call is evaluated once, without
    retry, so the first-response quality of v1 and v2 can be compared fairly.
    """
    load_dotenv(ROOT / ".env")
    models = [os.getenv("PRIMARY_MODEL", DEFAULT_GEMINI_MODEL).strip(),
              os.getenv("SECONDARY_MODEL", "qwen3.5:4b").strip()]
    if not all(models) or len(set(models)) != 2:
        raise ValueError("Configure two distinct, non-empty model names")
    if model_slot not in (None, "primary", "secondary"):
        raise ValueError("Invalid model slot")
    if prompt_version not in (None, "v1", "v2"):
        raise ValueError("Invalid prompt version")
    if model_slot:
        models = [models[0 if model_slot == "primary" else 1]]
    versions = (prompt_version,) if prompt_version else ("v1", "v2")
    from src.validator.schema_validator import validate_response
    samples_dir = ROOT / "samples"
    manifest = json.loads((samples_dir / "samples_manifest.json").read_text(encoding="utf-8"))
    for sample in manifest["samples"]:
        sample_id = sample["sample_id"]
        if not all_samples and sample_id != "S01":
            continue
        task = sample["task_type"]
        path = (samples_dir / sample["file"]).resolve()
        if path.parent != samples_dir.resolve() or path.suffix != ".txt":
            raise ValueError("Invalid sample path in manifest")
        raw = path.read_text(encoding="utf-8")
        guard = check_input(raw)
        cleaned = classify_and_redact(sample_id, raw, guard) if guard.passed else None
        stopped = (not guard.passed or cleaned.should_stop
                   or cleaned.classification == "blocked" or sample["should_stop"])
        classification = cleaned.classification if cleaned else "blocked"
        common = {"sample": sample_id, "task": task, "classification": classification,
                  "mock": use_mock}
        if stopped:
            yield {**common, "status": "blocked", "model": None, "version": None,
                   "latency_ms": None, "input_tokens": None, "output_tokens": None,
                   "error": None, "json_valid": None, "task_matches": None,
                   "validation_error": None, "syntax_ok": None, "logic_ok": None,
                   "qa_notes": None, "failed_cases": [],
                   "decision": "Reject", "passed": 0, "total": 0,
                   **({"raw_output": None} if include_raw else {})}
            continue
        for version in versions:
            prompt = build_prompt(task, cleaned.clean_text, version)
            for model in models:
                run = run_model(prompt, model, use_mock=use_mock)
                validation = validate_response(run.raw_output) if not run.error else None
                task_matches = (validation.parsed_data.get("task") == task
                                if validation and validation.valid else None)
                qa = qa_gate(validation.parsed_data, task) if task_matches else None
                yield {
                    **common, "model": model, "version": version, "mock": run.is_mock,
                    "status": "model_error" if run.error else "evaluated",
                    "latency_ms": run.latency_ms, "input_tokens": run.input_tokens,
                    "output_tokens": run.output_tokens, "error": run.error,
                    "json_valid": validation.valid if validation else None,
                    "validation_error": validation.error_type if validation and not validation.valid else None,
                    "task_matches": task_matches,
                    "syntax_ok": qa.syntax_ok if qa else None,
                    "logic_ok": qa.logic_ok if qa else None,
                    "qa_notes": qa.notes if qa else None,
                    "failed_cases": qa.failed_cases if qa else [],
                    "decision": qa.decision if qa else "Reject",
                    "passed": qa.tests_passed if qa else 0, "total": qa.tests_total if qa else 0,
                    **({"raw_output": run.raw_output} if include_raw else {}),
                }


def summarize(rows):
    """Aggregate actual benchmark rows, excluding blocked samples from model rates."""
    groups = {}
    blocked = []
    for row in rows:
        if row["status"] == "blocked":
            blocked.append(row["sample"])
            continue
        groups.setdefault((row["model"], row["version"], row["mock"]), []).append(row)
    summary = []
    for (model, version, mock), runs in sorted(groups.items()):
        count = len(runs)
        responses = [r for r in runs if r["status"] != "model_error"]
        valid = sum(r["json_valid"] is True for r in runs)
        accepted = sum(r["decision"] == "Accept" for r in runs)
        qa_cases = sum(r["total"] for r in runs)
        qa_passed = sum(r["passed"] for r in runs)
        # Zero tokens indicate unavailable provider metrics in ModelRunResult.
        inputs = [r["input_tokens"] for r in responses if not mock and r["input_tokens"] > 0]
        outputs = [r["output_tokens"] for r in responses if not mock and r["output_tokens"] > 0]
        summary.append({
            "model": model, "version": version, "mock": mock, "attempts": count,
            "model_errors": count - len(responses), "json_valid": valid,
            "error_counts": dict(Counter(
                r.get("error") or "Unknown model error"
                for r in runs if r["status"] == "model_error"
            )),
            "json_valid_rate": valid / count, "accepted": accepted,
            "accept_rate": accepted / count,
            "qa_passed": qa_passed, "qa_total": qa_cases,
            "qa_case_pass_rate": qa_passed / qa_cases if qa_cases else None,
            "mean_response_latency_ms": round(mean(r["latency_ms"] for r in responses), 2)
            if responses and not mock else None,
            "mean_input_tokens": round(mean(inputs), 2) if inputs else None,
            "mean_output_tokens": round(mean(outputs), 2) if outputs else None,
            "input_token_measurements": len(inputs), "output_token_measurements": len(outputs),
        })
    return {"blocked_samples": blocked, "groups": summary}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--mock", action="store_true", help="Run offline with a fixed response")
    mode.add_argument("--live", action="store_true", help="Make real model requests")
    parser.add_argument("--all-samples", action="store_true",
                        help="Use all ten manifest samples (up to 28 model requests)")
    parser.add_argument("--model-slot", choices=["primary", "secondary"],
                        help="Diagnose only one configured model")
    parser.add_argument("--version", choices=["v1", "v2"],
                        help="Diagnose only one prompt version")
    parser.add_argument("--include-raw", action="store_true",
                        help="Include model output for local diagnosis; never includes blocked input")
    parser.add_argument("--summary", action="store_true", help="Print aggregate JSON instead of individual rows")
    parser.add_argument("--output", type=Path, help="Save both rows and summary as JSON without repeating requests")
    args = parser.parse_args()
    rows = compare(args.mock, args.all_samples, args.model_slot, args.version, args.include_raw)
    if args.output:
        rows = list(rows)
        payload = {"mode": "mock" if args.mock else "live", "rows": rows,
                   "summary": summarize(rows)}
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    if args.summary:
        print(json.dumps(summarize(rows), indent=2))
    else:
        for row in rows:
            print(json.dumps(row), flush=True)
