"""CLI 1-lệnh điều phối toàn bộ 8 bước Safe AI Coding Assistant Pipeline."""

import argparse
import json
from pathlib import Path
import sys
from typing import Optional

from dotenv import load_dotenv

from src.audit.report_generator import generate_all_reports
from src.contracts import PipelineRequest, TaskType
from src.pipeline import PipelineExecutionDetail, SafeAIPipeline

ROOT = Path(__file__).resolve().parent
DEFAULT_SAMPLES_DIR = ROOT / "samples"
DEFAULT_REPORTS_DIR = ROOT / "reports"


def load_manifest(samples_dir: Path = DEFAULT_SAMPLES_DIR) -> list[dict]:
    """Đọc danh sách 10 mock samples từ samples/samples_manifest.json."""
    manifest_path = samples_dir / "samples_manifest.json"
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    return list(data.get("samples", []))


def load_sample_request(
    sample_id: str,
    prompt_version: str = "v2",
    models: Optional[list[str]] = None,
    use_mock: bool = False,
    samples_dir: Path = DEFAULT_SAMPLES_DIR,
) -> PipelineRequest:
    """Tải 1 mẫu theo sample_id (VD: S01..S10) từ manifest."""
    entries = load_manifest(samples_dir)
    target = next(
        (item for item in entries if item["sample_id"].upper() == sample_id.upper()),
        None,
    )
    if target is None:
        available = ", ".join(item["sample_id"] for item in entries)
        raise ValueError(f"Không tìm thấy sample '{sample_id}'. Hiện có: {available}")

    raw_text = (samples_dir / target["file"]).read_text(encoding="utf-8")
    task_type: TaskType = target["task_type"]
    return PipelineRequest(
        sample_id=target["sample_id"],
        task_type=task_type,
        raw_input=raw_text,
        prompt_version=prompt_version,
        models=list(models) if models else [],
        use_mock=use_mock,
    )


def _print_detail_summary(detail: PipelineExecutionDetail) -> None:
    redact = detail.redact_result
    redacted_summary = (
        ", ".join(
            f"{item.entity_type}->{item.placeholder}(x{item.count})"
            for item in redact.redacted_items
        )
        if redact and redact.redacted_items
        else "none"
    )
    for rec in detail.records:
        val_str = (
            "PASS"
            if (rec.validation and rec.validation.valid)
            else (
                f"FAIL({rec.validation.error_type}: {rec.validation.error_detail})"
                if rec.validation is not None
                else "SKIP"
            )
        )
        qa_str = (
            f"{rec.qa.tests_passed}/{rec.qa.tests_total} ({rec.qa.decision})"
            if rec.qa is not None
            else "SKIP"
        )
        print(
            f"[{rec.sample_id}] task={rec.task_type} | class={rec.classification} "
            f"| stopped={rec.stopped_early} | redacted={redacted_summary} "
            f"| model={rec.model_name} | prompt={rec.prompt_version} "
            f"| json={val_str} | qa={qa_str} | decision={rec.final_decision} "
            f"| latency={rec.latency_ms}ms"
        )


def cmd_run(args: argparse.Namespace) -> int:
    samples_dir = Path(args.samples_dir)
    reports_dir = Path(args.reports_dir)
    audit_path = reports_dir / "audit_log.jsonl"

    if args.sample:
        req = load_sample_request(
            sample_id=args.sample,
            prompt_version=args.prompt_version,
            models=args.models,
            use_mock=args.mock,
            samples_dir=samples_dir,
        )
    elif args.input is not None:
        req = PipelineRequest(
            sample_id=args.sample_id,
            task_type=args.task,
            raw_input=args.input,
            prompt_version=args.prompt_version,
            models=list(args.models) if args.models else [],
            use_mock=args.mock,
        )
    else:
        print("Lỗi: Cần truyền --sample <S01..S10> hoặc --input <văn bản>.", file=sys.stderr)
        return 2

    pipeline = SafeAIPipeline(log_path=audit_path)
    detail = pipeline.execute_detailed(req)
    _print_detail_summary(detail)
    print(f"Audit log: {audit_path}")
    return 0


def cmd_benchmark(args: argparse.Namespace) -> int:
    samples_dir = Path(args.samples_dir)
    reports_dir = Path(args.reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)

    # Mặc định giữ nguyên lịch sử audit_log.jsonl (append-only); chỉ xóa khi truyền --fresh-audit
    audit_path = reports_dir / "audit_log.jsonl"
    if args.fresh_audit and audit_path.exists():
        audit_path.unlink()

    pipeline = SafeAIPipeline(log_path=audit_path)
    manifest = load_manifest(samples_dir)

    print(
        f"=== Safe AI Pipeline Benchmark ({len(manifest)} samples | "
        f"mode={'MOCK' if args.mock else 'LIVE'} | prompt={args.prompt_version}) ==="
    )

    main_details: list[PipelineExecutionDetail] = []
    for entry in manifest:
        req = load_sample_request(
            sample_id=entry["sample_id"],
            prompt_version=args.prompt_version,
            models=args.models,
            use_mock=args.mock,
            samples_dir=samples_dir,
        )
        detail = pipeline.execute_detailed(req)
        _print_detail_summary(detail)
        main_details.append(detail)

    # So sánh prompt before/after (v1 vs v2) trên mẫu compare_sample (mặc định S01)
    print(f"\n=== Prompt Before/After Comparison (v1 vs v2 on {args.compare_sample}) ===")
    prompt_compare_details: list[PipelineExecutionDetail] = []
    for version in ("v1", "v2"):
        req = load_sample_request(
            sample_id=args.compare_sample,
            prompt_version=version,
            models=args.models,
            use_mock=args.mock,
            samples_dir=samples_dir,
        )
        detail = pipeline.execute_detailed(req)
        _print_detail_summary(detail)
        prompt_compare_details.append(detail)

    outputs = generate_all_reports(
        main_details=main_details,
        prompt_compare_details=prompt_compare_details,
        reports_dir=reports_dir,
    )

    print("\n=== Generated Reports ===")
    for label, path in outputs.items():
        print(f"- {label}: {path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="Safe AI Coding Assistant Pipeline — 1-command CLI (Steps 1–8).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Subcommand: run
    p_run = subparsers.add_parser(
        "run",
        help="Chạy pipeline 8 bước cho 1 mẫu (--sample S01..S10) hoặc văn bản trực tiếp (--input).",
    )
    p_run.add_argument("--sample", type=str, default=None, help="Mã mẫu trong samples_manifest.json (VD: S01, S04, S08)")
    p_run.add_argument("--input", type=str, default=None, help="Chuỗi đầu vào trực tiếp")
    p_run.add_argument("--sample-id", type=str, default="CLI", help="Mã định danh mẫu khi dùng --input (mặc định: CLI)")
    p_run.add_argument("--task", choices=["generate", "debug", "review"], default="generate", help="Loại tác vụ khi dùng --input")
    p_run.add_argument("--prompt-version", choices=["v1", "v2"], default="v2", help="Phiên bản prompt template (mặc định: v2)")
    p_run.add_argument("--models", nargs="+", default=None, help="Danh sách model (mặc định đọc PRIMARY_MODEL, SECONDARY_MODEL)")
    p_run.add_argument("--mock", action="store_true", help="Chạy chế độ mock offline (không gọi API thật)")
    p_run.add_argument("--samples-dir", type=str, default=str(DEFAULT_SAMPLES_DIR), help="Thư mục chứa bộ samples")
    p_run.add_argument("--reports-dir", type=str, default=str(DEFAULT_REPORTS_DIR), help="Thư mục ghi audit_log.jsonl")
    p_run.set_defaults(func=cmd_run)

    # Subcommand: benchmark
    p_bench = subparsers.add_parser(
        "benchmark",
        help="Chạy toàn bộ 10 samples + so sánh 2 models + so sánh prompt v1/v2 và tự sinh 5 tệp báo cáo trong reports/.",
    )
    p_bench.add_argument("--prompt-version", choices=["v1", "v2"], default="v2", help="Phiên bản prompt chính cho 10 samples (mặc định: v2)")
    p_bench.add_argument("--compare-sample", type=str, default="S01", help="Mẫu dùng so sánh prompt v1 vs v2 (mặc định: S01)")
    p_bench.add_argument("--models", nargs="+", default=None, help="Danh sách model so sánh (mặc định đọc từ .env)")
    p_bench.add_argument("--mock", action="store_true", help="Chạy chế độ mock offline (không gọi API thật)")
    p_bench.add_argument("--samples-dir", type=str, default=str(DEFAULT_SAMPLES_DIR), help="Thư mục chứa bộ samples")
    p_bench.add_argument("--reports-dir", type=str, default=str(DEFAULT_REPORTS_DIR), help="Thư mục xuất 5 tệp báo cáo")
    p_bench.add_argument(
        "--fresh-audit",
        action="store_true",
        help="Xóa audit_log.jsonl cũ trước khi chạy benchmark (mặc định giữ và ghi nối tiếp lịch sử).",
    )
    p_bench.set_defaults(func=cmd_benchmark)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    load_dotenv(ROOT / ".env")
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
