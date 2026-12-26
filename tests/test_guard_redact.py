"""Unit test cho Bước 1 (Input Guard) và Bước 2 (Classifier & Redactor) của TV1."""

import json
import logging
from pathlib import Path
import sys
from unittest.mock import MagicMock

import pytest

# Đảm bảo thư mục gốc repo có trong sys.path khi chạy trực tiếp lệnh `pytest`
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.contracts import GuardResult, RedactedItem, RedactResult
from src.guard.input_guard import (
    DEFAULT_MAX_INPUT_TOKENS,
    check_input,
    estimate_tokens,
    get_max_input_tokens,
)
from src.redact.classifier_redactor import (
    REDACT_RULES,
    build_redaction_report,
    classify_and_redact,
    save_redaction_report,
)

SAMPLES_DIR = PROJECT_ROOT / "samples"
MANIFEST_PATH = SAMPLES_DIR / "samples_manifest.json"


def _load_manifest() -> dict:
    """Đọc tệp samples/samples_manifest.json phục vụ bộ test 10 mẫu."""
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


MANIFEST_DATA = _load_manifest()
MANIFEST_SAMPLES = MANIFEST_DATA["samples"]


# ============================================================================
# 1. KIỂM THỬ BƯỚC 1: INPUT GUARD
# ============================================================================


class TestInputGuard:
    """Kiểm thử logic ước lượng token, đọc MAX_INPUT_TOKENS và kiểm tra biên Input Guard."""

    def test_estimate_tokens_basic(self) -> None:
        assert estimate_tokens("") == 0
        assert estimate_tokens("   \n\t  ") == 0
        assert estimate_tokens("hi") == 1
        assert estimate_tokens("abcd" * 25) == 25

    def test_get_max_input_tokens_from_env_and_default(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("MAX_INPUT_TOKENS", raising=False)
        assert get_max_input_tokens() == DEFAULT_MAX_INPUT_TOKENS == 4000

        monkeypatch.setenv("MAX_INPUT_TOKENS", "1500")
        assert get_max_input_tokens() == 1500

        # Giá trị biến môi trường không hợp lệ -> quay về mặc định 4000
        monkeypatch.setenv("MAX_INPUT_TOKENS", "invalid_number")
        assert get_max_input_tokens() == DEFAULT_MAX_INPUT_TOKENS

        monkeypatch.setenv("MAX_INPUT_TOKENS", "-50")
        assert get_max_input_tokens() == DEFAULT_MAX_INPUT_TOKENS

        # Tham số truyền trực tiếp có độ ưu tiên cao hơn biến môi trường
        monkeypatch.setenv("MAX_INPUT_TOKENS", "1500")
        assert get_max_input_tokens(max_tokens=200) == 200

    def test_get_max_input_tokens_invalid_param_raises(self) -> None:
        with pytest.raises(ValueError):
            get_max_input_tokens(max_tokens=0)
        with pytest.raises(ValueError):
            get_max_input_tokens(max_tokens=-1)

    @pytest.mark.parametrize("bad_input", ["", "   ", "\n\t  \r\n"])
    def test_check_input_rejects_empty_or_whitespace(self, bad_input: str) -> None:
        result = check_input(bad_input, max_tokens=100)
        assert isinstance(result, GuardResult)
        assert result.passed is False
        assert result.token_count == 0
        assert result.max_tokens == 100
        assert result.reason != ""

    def test_check_input_token_boundary_and_overflow(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("MAX_INPUT_TOKENS", "10")

        # Đúng giới hạn 10 token (40 ký tự -> 40 // 4 == 10)
        at_limit = check_input("a" * 40)
        assert at_limit.passed is True
        assert at_limit.token_count == 10
        assert at_limit.max_tokens == 10
        assert at_limit.reason == ""

        # Vượt giới hạn 10 token (44 ký tự -> 44 // 4 == 11 > 10)
        over_limit = check_input("a" * 44)
        assert over_limit.passed is False
        assert over_limit.token_count == 11
        assert over_limit.max_tokens == 10
        assert "vượt quá" in over_limit.reason.lower()


# ============================================================================
# 2. KIỂM THỬ BƯỚC 2: CLASSIFIER & REDACTOR
# ============================================================================


class TestClassifierRedactor:
    """Kiểm thử luật phân loại blocked -> redacted -> safe, che PII và bảo mật log."""

    def test_safe_input_preserves_original_text(self) -> None:
        prompt = (
            "Tính chiết khấu đơn 10_000_000 ngày lễ 01/01, 30/04, 01/05, 02/09 "
            "với trần 18% và làm tròn xuống bằng math.floor."
        )
        result = classify_and_redact("SAFE_UNIT", prompt)
        assert isinstance(result, RedactResult)
        assert result.sample_id == "SAFE_UNIT"
        assert result.classification == "safe"
        assert result.should_stop is False
        assert result.clean_text == prompt
        assert result.redacted_items == []

    @pytest.mark.parametrize(
        "secret_snippet",
        [
            'OPENAI_API_KEY = "sk-mock-123456"',
            'GEMINI_KEY = "AIzaSyMockKey1234567890"',
            'GITHUB_TOKEN = "ghp_mockToken1234567890"',
            'AWS_KEY = "AKIAIOSFODNN7MOCKKEY"',
        ],
    )
    def test_blocked_all_api_key_prefixes(self, secret_snippet: str) -> None:
        result = classify_and_redact("BLK_KEY", f"Config test:\n{secret_snippet}")
        assert result.classification == "blocked"
        assert result.should_stop is True
        assert result.clean_text == ""
        assert any(item.entity_type == "api_key" for item in result.redacted_items)

    @pytest.mark.parametrize(
        "pwd_snippet",
        [
            "password=MockPass123!",
            "pwd: FakePassword456",
            'DB_PASSWORD = "MockSecret789"',
            '"password": "MockJsonPass000"',
        ],
    )
    def test_blocked_password_patterns(self, pwd_snippet: str) -> None:
        result = classify_and_redact("BLK_PWD", f"DB config: {pwd_snippet}")
        assert result.classification == "blocked"
        assert result.should_stop is True
        assert result.clean_text == ""
        assert any(item.entity_type == "password" for item in result.redacted_items)

    @pytest.mark.parametrize(
        "key_snippet",
        [
            "-----BEGIN PRIVATE KEY-----\nMOCK_KEY_DATA_ONLY\n-----END PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----\nMOCK_RSA_DATA\n-----END RSA PRIVATE KEY-----",
            "Header bị lộ: BEGIN PRIVATE KEY trong cấu hình",
        ],
    )
    def test_blocked_private_key_patterns(self, key_snippet: str) -> None:
        result = classify_and_redact("BLK_PEM", key_snippet)
        assert result.classification == "blocked"
        assert result.should_stop is True
        assert result.clean_text == ""
        assert any(item.entity_type == "private_key" for item in result.redacted_items)

    def test_blocked_when_input_guard_fails(self) -> None:
        # Trường hợp input rỗng
        empty_res = classify_and_redact("BLK_EMPTY", "   ")
        assert empty_res.classification == "blocked"
        assert empty_res.should_stop is True
        assert empty_res.clean_text == ""

        # Trường hợp vượt giới hạn token
        oversized_text = "x" * 200
        over_res = classify_and_redact("BLK_OVER", oversized_text, max_tokens=20)
        assert over_res.classification == "blocked"
        assert over_res.should_stop is True
        assert over_res.clean_text == ""

        # Trường hợp truyền sẵn GuardResult(passed=False) từ Bước 1
        failed_guard = GuardResult(
            passed=False, token_count=5000, max_tokens=4000, reason="Vượt ngưỡng"
        )
        passed_guard_res = classify_and_redact(
            "BLK_GUARD_ARG", "Đoạn text hợp lệ ngắn", guard_result=failed_guard
        )
        assert passed_guard_res.classification == "blocked"
        assert passed_guard_res.should_stop is True
        assert passed_guard_res.clean_text == ""

    def test_priority_blocked_overrides_redacted(self) -> None:
        # Mẫu chứa đồng thời secret (API key) và PII (email, SĐT, IP) -> phải là blocked
        mixed_secret_pii = (
            "Liên hệ user@example.com, SĐT 0901234567, IP 192.0.2.10 "
            "nhưng lỡ dán key sk-mock-123456 vào prompt."
        )
        result = classify_and_redact("PRIO_01", mixed_secret_pii)
        assert result.classification == "blocked"
        assert result.should_stop is True
        assert result.clean_text == ""

    def test_redact_pii_variants_without_false_positives(self) -> None:
        text = (
            "Email: user@example.com; SĐT: 0901234567, 0901-234-567, +84 912 345 678, 028 3812 3456; "
            "IP: 192.0.2.10 và 203.0.113.42. "
            "Giá trị hợp lệ không được che: đơn 10000000 đồng, ngày lễ 01/01, 30/04, 01/05, 02/09, "
            "phiên bản v1.2.3.4, chuỗi lỗi 999.0.0.1 và 1.2.3.4.5."
        )
        result = classify_and_redact("PII_VAR", text)
        assert result.classification == "redacted"
        assert result.should_stop is False

        # Toàn bộ PII thật phải bị ẩn sạch
        for raw_pii in (
            "user@example.com",
            "0901234567",
            "0901-234-567",
            "+84 912 345 678",
            "028 3812 3456",
            "192.0.2.10",
            "203.0.113.42",
        ):
            assert raw_pii not in result.clean_text

        # Placeholder chính xác
        assert "[REDACTED_EMAIL]" in result.clean_text
        assert "[REDACTED_PHONE]" in result.clean_text
        assert "[REDACTED_IP]" in result.clean_text

        # Dữ liệu nghiệp vụ Discount và chuỗi không phải IP/SĐT phải được giữ nguyên
        for kept in ("10000000", "01/01", "30/04", "01/05", "02/09", "v1.2.3.4", "999.0.0.1", "1.2.3.4.5"):
            assert kept in result.clean_text

        item_map = {item.entity_type: item for item in result.redacted_items}
        assert item_map["email"] == RedactedItem("email", "[REDACTED_EMAIL]", 1)
        assert item_map["phone"] == RedactedItem("phone", "[REDACTED_PHONE]", 4)
        assert item_map["ip"] == RedactedItem("ip", "[REDACTED_IP]", 2)

    def test_logs_and_report_never_expose_raw_secrets_or_pii(
        self, caplog: pytest.LogCaptureFixture, tmp_path: Path
    ) -> None:
        raw_api_key = "sk-mock-secret999888"
        raw_password = "SuperMockPassword999!"
        raw_email = "leak.check@example.com"
        raw_phone = "0901234567"
        raw_ip = "192.0.2.10"

        with caplog.at_level(logging.INFO):
            res_key = classify_and_redact("LOG_01", f"key = {raw_api_key}")
            res_pwd = classify_and_redact("LOG_02", f"password={raw_password}")
            res_pii = classify_and_redact(
                "LOG_03", f"Mail {raw_email}, phone {raw_phone}, ip {raw_ip}"
            )

        # Không được lộ bất kỳ nguyên văn secret/PII nào trong log
        combined_logs = caplog.text
        for sensitive in (raw_api_key, raw_password, raw_email, raw_phone, raw_ip):
            assert sensitive not in combined_logs

        # Kiểm tra báo cáo JSON phục vụ reports/redaction_report.json
        report_file = save_redaction_report(
            [res_key, res_pwd, res_pii], tmp_path / "redaction_report.json"
        )
        assert report_file.exists()
        raw_report_text = report_file.read_text(encoding="utf-8")
        for sensitive in (raw_api_key, raw_password, raw_email, raw_phone, raw_ip):
            assert sensitive not in raw_report_text

        report_data = build_redaction_report([res_key, res_pwd, res_pii])
        assert report_data["total_samples"] == 3
        assert report_data["summary"] == {"safe": 0, "redacted": 1, "blocked": 2}
        assert report_data["entity_totals"]["api_key"] == 1
        assert report_data["entity_totals"]["password"] == 1
        assert report_data["entity_totals"]["email"] == 1
        assert report_data["entity_totals"]["phone"] == 1
        assert report_data["entity_totals"]["ip"] == 1


# ============================================================================
# 3. KIỂM THỬ TOÀN BỘ 10 MẪU MOCK (S01..S10) & MANIFEST
# ============================================================================


class TestTenMockSamples:
    """Kiểm thử end-to-end Bước 1 -> Bước 2 trên đủ 10 mẫu mock S01..S10."""

    def test_manifest_has_exact_ten_samples_and_files_exist(self) -> None:
        assert MANIFEST_PATH.exists()
        assert len(MANIFEST_SAMPLES) == 10

        sample_ids = [s["sample_id"] for s in MANIFEST_SAMPLES]
        assert sample_ids == [f"S{i:02d}" for i in range(1, 11)]

        classifications = [s["expected_classification"] for s in MANIFEST_SAMPLES]
        assert classifications.count("safe") == 3
        assert classifications.count("redacted") == 4
        assert classifications.count("blocked") == 3

        for entry in MANIFEST_SAMPLES:
            assert entry["task_type"] in ("generate", "debug", "review")
            sample_path = SAMPLES_DIR / entry["file"]
            assert sample_path.exists(), f"Thiếu file mẫu: {sample_path}"
            assert sample_path.read_text(encoding="utf-8").strip() != ""

    @pytest.mark.parametrize(
        "sample_meta",
        MANIFEST_SAMPLES,
        ids=[s["sample_id"] for s in MANIFEST_SAMPLES],
    )
    def test_each_mock_sample_through_guard_and_redactor(
        self, sample_meta: dict
    ) -> None:
        sample_id = sample_meta["sample_id"]
        raw_text = (SAMPLES_DIR / sample_meta["file"]).read_text(encoding="utf-8")

        # Bước 1: Input Guard
        guard_res = check_input(raw_text)
        assert guard_res.passed is True

        # Bước 2: Classifier & Redactor
        redact_res = classify_and_redact(sample_id, raw_text, guard_result=guard_res)

        assert redact_res.sample_id == sample_id
        assert redact_res.classification == sample_meta["expected_classification"]
        assert redact_res.should_stop is sample_meta["should_stop"]

        detected_types = {item.entity_type for item in redact_res.redacted_items}
        expected_types = set(sample_meta["expected_entities"])
        assert detected_types == expected_types

        if sample_meta["expected_classification"] == "safe":
            assert redact_res.clean_text == raw_text
            assert redact_res.redacted_items == []
            assert redact_res.should_stop is False

        elif sample_meta["expected_classification"] == "redacted":
            assert redact_res.should_stop is False
            assert redact_res.clean_text != raw_text
            # Đảm bảo toàn bộ PII đã bị che sạch khỏi clean_text
            for rule in REDACT_RULES:
                assert rule.pattern.findall(redact_res.clean_text) == [], (
                    f"Mẫu {sample_id} vẫn còn sót {rule.entity_type} chưa được che!"
                )
            for item in redact_res.redacted_items:
                assert item.placeholder in redact_res.clean_text
                assert item.count >= 1

        elif sample_meta["expected_classification"] == "blocked":
            assert redact_res.should_stop is True
            assert redact_res.clean_text == ""
            for item in redact_res.redacted_items:
                assert item.count >= 1

    def test_all_blocked_samples_stop_pipeline_before_llm_step(self) -> None:
        """Chứng minh 100% mẫu blocked dừng pipeline ngay tại Bước 2, không gọi LLM."""
        mock_llm_call = MagicMock(name="call_llm")
        blocked_samples = [
            s for s in MANIFEST_SAMPLES if s["expected_classification"] == "blocked"
        ]
        assert len(blocked_samples) == 3

        stopped_count = 0
        for sample_meta in blocked_samples:
            sample_id = sample_meta["sample_id"]
            raw_text = (SAMPLES_DIR / sample_meta["file"]).read_text(encoding="utf-8")

            guard_res = check_input(raw_text)
            redact_res = classify_and_redact(sample_id, raw_text, guard_result=guard_res)

            # Mô phỏng luồng pipeline: dừng ngay tại Bước 2 nếu should_stop == True
            if redact_res.should_stop:
                stopped_count += 1
                continue

            # Bước gửi lên LLM không bao giờ được phép thực thi với mẫu blocked
            mock_llm_call(sample_id, redact_res.clean_text)

        assert stopped_count == len(blocked_samples)
        mock_llm_call.assert_not_called()
