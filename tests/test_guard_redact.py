"""Unit test cho Bước 1 (Input Guard) và Bước 2 (Classifier & Redactor + Redaction Log) của TV1."""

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
    classify_and_redact_with_log,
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
# 2. KIỂM THỬ BƯỚC 2: CLASSIFIER, REDACTOR & REDACTION LOG
# ============================================================================


class TestClassifierRedactor:
    """Kiểm thử phân loại blocked -> redacted -> safe, che PII VN và redaction log an toàn."""

    def test_safe_input_preserves_original_text(self) -> None:
        prompt = (
            "Tính chiết khấu đơn 10_000_000 ngày lễ 01/01, 30/04, 01/05, 02/09 "
            "với trần 18% và làm tròn xuống bằng math.floor."
        )
        result, log_entry = classify_and_redact_with_log("SAFE_UNIT", prompt)
        assert isinstance(result, RedactResult)
        assert result.sample_id == "SAFE_UNIT"
        assert result.classification == "safe"
        assert result.should_stop is False
        assert result.clean_text == prompt
        assert result.redacted_items == []
        assert log_entry["decision"] == "allow"
        assert log_entry["total_replacements"] == 0
        assert log_entry["items"] == []

    @pytest.mark.parametrize(
        "secret_snippet",
        [
            'OPENAI_API_KEY = "sk-mock-123456"',
            'OPENAI_API_KEY = "sk - mock - 1234567890abcdef"',
            'OPENAI_API_KEY = "s k - m o c k - 1 2 3 4 5 6 7 8"',
            'OPENAI_API_KEY = "sk-mock 1234567890abcdef"',
            'GEMINI_KEY = "AIzaSyMockKey1234567890"',
            'GEMINI_KEY = "A I z a Sy Mock Key 123456"',
            'GITHUB_TOKEN = "ghp_mockToken1234567890"',
            'GITHUB_TOKEN = "g h p _ mock Token 123456"',
            'AWS_KEY = "AKIAIOSFODNN7MOCKKEY"',
            'AWS_KEY = "A K I A IOSFODNN7MOCKKEY"',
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
            "pass word = MockPass123!",
            "p a s s w o r d = MockPass123!",
            "p a s s w o r d : Mock Pass 123!",
            "p a s s w d = MockPass123!",
            "pwd: FakePassword456",
            "p w d : FakePassword456",
            "p w d = FakePassword456",
            'DB_PASSWORD = "MockSecret789"',
            'DB_PASS WORD = "MockSecret789"',
            '"password": "MockJsonPass000"',
            '"p a s s w o r d" : "MockJsonPass000"',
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
            "----- BEGIN PRIVATE KEY -----\nMOCK_KEY_DATA_ONLY\n----- END PRIVATE KEY -----",
            "-----BEGIN RSA PRIVATE KEY-----\nMOCK_RSA_DATA\n-----END RSA PRIVATE KEY-----",
            "Header bị lộ: BEGIN PRIVATE KEY trong cấu hình",
            "Header bị lộ: B E G I N  P R I V A T E  K E Y trong cấu hình",
        ],
    )
    def test_blocked_private_key_patterns(self, key_snippet: str) -> None:
        result = classify_and_redact("BLK_PEM", key_snippet)
        assert result.classification == "blocked"
        assert result.should_stop is True
        assert result.clean_text == ""
        assert any(item.entity_type == "private_key" for item in result.redacted_items)

    def test_blocked_spaced_api_key_and_password_combined(self) -> None:
        prompt = (
            "Fix loi ket noi API giup minh voi key sk - mock - 1234567890abcdef "
            "va pass word = MockPass123!"
        )
        result, log_entry = classify_and_redact_with_log("BLK_COMBO_SPACED", prompt)
        assert result.classification == "blocked"
        assert result.should_stop is True
        assert result.clean_text == ""
        detected = {item.entity_type for item in result.redacted_items}
        assert {"api_key", "password"}.issubset(detected)
        assert log_entry["decision"] == "block"
        serialized_log = json.dumps(log_entry, ensure_ascii=False)
        assert "1234567890abcdef" not in serialized_log
        assert "MockPass123!" not in serialized_log

    @pytest.mark.parametrize("empty_text", ["", "   ", "\n\t  "])
    def test_blocked_empty_or_whitespace_input(self, empty_text: str) -> None:
        result, log_entry = classify_and_redact_with_log("BLK_EMPTY", empty_text)
        assert result.classification == "blocked"
        assert result.should_stop is True
        assert result.clean_text == ""
        assert log_entry["decision"] == "block"
        assert log_entry["should_stop"] is True

    def test_blocked_when_exceeding_max_input_tokens(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Vượt MAX_INPUT_TOKENS đọc từ biến môi trường (kể cả khi chứa PII)
        monkeypatch.setenv("MAX_INPUT_TOKENS", "15")
        oversized_with_pii = "Email user@example.com " + ("x" * 100)
        over_env_res, over_env_log = classify_and_redact_with_log(
            "BLK_ENV_OVER", oversized_with_pii
        )
        assert over_env_res.classification == "blocked"
        assert over_env_res.should_stop is True
        assert over_env_res.clean_text == ""
        assert over_env_log["decision"] == "block"
        assert "user@example.com" not in json.dumps(over_env_log, ensure_ascii=False)

        # Vượt max_tokens truyền trực tiếp
        over_param_res = classify_and_redact("BLK_OVER", "x" * 200, max_tokens=20)
        assert over_param_res.classification == "blocked"
        assert over_param_res.should_stop is True
        assert over_param_res.clean_text == ""

        # Truyền sẵn GuardResult(passed=False) từ Bước 1
        failed_guard = GuardResult(
            passed=False, token_count=5000, max_tokens=4000, reason="Vượt ngưỡng"
        )
        passed_guard_res = classify_and_redact(
            "BLK_GUARD_ARG", "Đoạn text hợp lệ ngắn", guard_result=failed_guard
        )
        assert passed_guard_res.classification == "blocked"
        assert passed_guard_res.should_stop is True
        assert passed_guard_res.clean_text == ""

    @pytest.mark.parametrize(
        "secret_part,expected_secret_type",
        [
            ("sk-mock-123456789", "api_key"),
            ("AIzaSyMockKey12345678", "api_key"),
            ("password=MockMixedPass123!", "password"),
            ("-----BEGIN PRIVATE KEY-----\nMOCK_DATA\n-----END PRIVATE KEY-----", "private_key"),
        ],
    )
    def test_priority_blocked_overrides_redacted(
        self, secret_part: str, expected_secret_type: str
    ) -> None:
        # Input trộn cả PII (email, SĐT VN, IP) và Secret -> bắt buộc blocked và clean_text rỗng
        mixed_secret_pii = (
            f"Liên hệ user@example.com, SĐT 0381234567, +84901234567, IP 192.0.2.10 "
            f"kèm dữ liệu nhạy cảm: {secret_part}"
        )
        result, log_entry = classify_and_redact_with_log("PRIO_MIXED", mixed_secret_pii)
        assert result.classification == "blocked"
        assert result.should_stop is True
        assert result.clean_text == ""
        assert any(
            item.entity_type == expected_secret_type for item in result.redacted_items
        )
        assert log_entry["classification"] == "blocked"
        assert log_entry["decision"] == "block"
        assert log_entry["should_stop"] is True

        # Không lọt secret hay PII vào log_entry
        serialized_log = json.dumps(log_entry, ensure_ascii=False)
        for sensitive in (secret_part, "user@example.com", "0381234567", "+84901234567", "192.0.2.10"):
            assert sensitive not in serialized_log

    @pytest.mark.parametrize(
        "raw_email",
        [
            "user@example.com",
            "a@gmail.com",
            "a @gmail.com",
            "a@ gmail.com",
            "a @ gmail.com",
            "user.name @ example.org",
            "user . name @ gmail . com",
            "a @ gmail . com",
            "a @gmail .com",
            "a @gmail. com",
            "dev+tag @ sub.example.com.vn",
        ],
    )
    def test_redact_email_including_spaced_variants(self, raw_email: str) -> None:
        text = f"Xin chao. Gửi phản hồi tới {raw_email}. Cảm ơn bạn!"
        result, log_entry = classify_and_redact_with_log("EMAIL_VAR", text)
        assert result.classification == "redacted"
        assert result.should_stop is False
        assert raw_email not in result.clean_text
        assert result.clean_text == "Xin chao. Gửi phản hồi tới [REDACTED_EMAIL]. Cảm ơn bạn!"
        assert result.redacted_items == [RedactedItem("email", "[REDACTED_EMAIL]", 1)]
        assert log_entry["decision"] == "redact_and_continue"
        assert raw_email not in json.dumps(log_entry, ensure_ascii=False)

    @pytest.mark.parametrize(
        "raw_ip",
        [
            "192.0.2.10",
            "192.168.1.1",
            "192 . 168 . 1 . 1",
            "192. 168. 1. 1",
            "192 .168 .1 .1",
            "19 2 . 1 68 . 1 . 1",
            "1 9 2 . 1 6 8 . 0 . 1",
            "1 9 2.1 6 8.1.1",
            "19 2 . 1 68 . 1 0 . 2 5 5",
            "10 . 0 . 0 . 1",
        ],
    )
    def test_redact_ipv4_including_spaced_variants(self, raw_ip: str) -> None:
        text = f"Server chạy tại IP {raw_ip}. Vui lòng kiểm tra!"
        result, log_entry = classify_and_redact_with_log("IP_VAR", text)
        assert result.classification == "redacted"
        assert result.should_stop is False
        assert raw_ip not in result.clean_text
        assert result.clean_text == "Server chạy tại IP [REDACTED_IP]. Vui lòng kiểm tra!"
        assert result.redacted_items == [RedactedItem("ip", "[REDACTED_IP]", 1)]
        assert log_entry["decision"] == "redact_and_continue"
        assert raw_ip not in json.dumps(log_entry, ensure_ascii=False)

    def test_ipv4_edge_cases_and_false_positive_guards(self) -> None:
        # Không nuốt số rời đứng ngay sau IP chuẩn; vẫn bắt IP sau số thứ tự "1. "
        text = "1. Server 192.168.1.1 25 ms, cổng 19 2 . 1 68 . 1 . 1:8080"
        res = classify_and_redact("IP_EDGE", text)
        assert res.classification == "redacted"
        assert res.clean_text == "1. Server [REDACTED_IP] 25 ms, cổng [REDACTED_IP]:8080"
        assert res.redacted_items == [RedactedItem("ip", "[REDACTED_IP]", 2)]

        # Không nhận nhầm số thập phân, tiền tệ VNĐ, chuỗi >4 đoạn tách dấu chấm hay IP vượt 255
        safe_text = (
            "Chiết khấu 0.05, 0.15, trần 0.18; đơn 1.000.000.000 VNĐ; "
            "phiên bản v1.2.3.4; lỗi 256.0.0.1, 999.0.0.1, 1.2.3.4.5 và 1 . 2 . 3 . 4 . 5."
        )
        safe_res = classify_and_redact("IP_SAFE", safe_text)
        assert safe_res.classification == "safe"
        assert safe_res.clean_text == safe_text

    def test_email_rule_does_not_match_python_decorators(self) -> None:
        code = (
            "@dataclass\n"
            "@pytest.mark.parametrize('x', [1, 2])\n"
            "- @pytest.mark.skip\n"
            "def calc(x): return x\n"
        )
        result = classify_and_redact("DECORATOR_SAFE", code)
        assert result.classification == "safe"
        assert result.clean_text == code

    @pytest.mark.parametrize(
        "vn_phone",
        [
            # Đủ 5 đầu số di động Việt Nam: 03, 05, 07, 08, 09
            "0321234567",
            "038-123-4567",
            "0561234567",
            "0589 123 456",
            "0701234567",
            "077.123.4567",
            "0811234567",
            "0888-123-456",
            "0901234567",
            "09 0123 4567",
            # SĐT cố tình tách cách từng chữ số / tách nhóm bất kỳ (VD: 0 9 1 8 ...)
            "0 9 1 8 2 3 4 5 6 7",
            "0 9 1 8 234 567",
            "09 18 23 45 67",
            "0-9-1-8-2-3-4-5-6-7",
            "0.9.1.8.2.3.4.5.6.7",
            "0 . 9 . 1 . 8 . 2 . 3 . 4 . 5 . 6 . 7",
            "0 9 1 8 - 2 3 4 - 5 6 7",
            "(090) 123 4567",
            "(0918) 234 567",
            "(0 9 1 8) 2 3 4 5 6 7",
            "0 3 8 1 2 3 4 5 6 7",
            "0 5 6 1 2 3 4 5 6 7",
            "0 7 0 1 2 3 4 5 6 7",
            "0 8 1 1 2 3 4 5 6 7",
            # Quốc tế +84 / (+84) / +84 (0) / 84 E.164 (kể cả khi cách từng chữ số)
            "+84321234567",
            "+84561234567",
            "+84701234567",
            "+84811234567",
            "+84901234567",
            "+84 912 345 678",
            "+84-38-123-4567",
            "(+84) 701.234.567",
            "( + 8 4 ) 9 1 8 2 3 4 5 6 7",
            "+84 (0) 381 234 567",
            "+84 9 1 8 2 3 4 5 6 7",
            "+ 8 4 9 1 8 2 3 4 5 6 7",
            "+84 0 9 1 8 2 3 4 5 6 7",
            "84901234567",
            "84 9 1 8 2 3 4 5 6 7",
            # Cố định Việt Nam 02x và +84 2x
            "028 3812 3456",
            "(028) 3812 3456",
            "0 2 8 3 8 1 2 3 4 5 6",
            "(0 2 8) 3 8 1 2 3 4 5 6",
            "0236 381 2345",
            "+84 28 3812 3456",
        ],
    )
    def test_redact_all_vietnamese_phone_formats(self, vn_phone: str) -> None:
        text = f"Khách hàng liên hệ qua SĐT {vn_phone} để hỏi chiết khấu 10%."
        result, log_entry = classify_and_redact_with_log("VN_PHONE", text)
        assert result.classification == "redacted"
        assert result.should_stop is False
        assert vn_phone not in result.clean_text
        assert "[REDACTED_PHONE]" in result.clean_text
        assert result.redacted_items == [RedactedItem("phone", "[REDACTED_PHONE]", 1)]
        assert log_entry["decision"] == "redact_and_continue"
        assert log_entry["items"][0]["positions"][0]["line"] == 1
        assert vn_phone not in json.dumps(log_entry, ensure_ascii=False)

    def test_redact_pii_variants_without_false_positives(self) -> None:
        text = (
            "Email: user@example.com; SĐT: 0321234567, 0589-123-456, 077.123.4567, "
            "0888 123 456, 0901234567, +84 912 345 678, 028 3812 3456; "
            "IP: 192.0.2.10 và 203.0.113.42. "
            "Giá trị hợp lệ không được che: đơn 10000000 đồng, ngày lễ 01/01, 30/04, 01/05, 02/09, "
            "đầu số cũ không hợp lệ 0123456789, 0400000000, (+84) 123 456 789, "
            "phiên bản v1.2.3.4, chuỗi lỗi 999.0.0.1 và 1.2.3.4.5."
        )
        result = classify_and_redact("PII_VAR", text)
        assert result.classification == "redacted"
        assert result.should_stop is False

        # Toàn bộ PII thật phải bị ẩn sạch
        for raw_pii in (
            "user@example.com",
            "0321234567",
            "0589-123-456",
            "077.123.4567",
            "0888 123 456",
            "0901234567",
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

        # Dữ liệu nghiệp vụ Discount và chuỗi không phải SĐT/IP hợp lệ phải được giữ nguyên
        for kept in (
            "10000000",
            "01/01",
            "30/04",
            "01/05",
            "02/09",
            "0123456789",
            "0400000000",
            "(+84) 123 456 789",
            "v1.2.3.4",
            "999.0.0.1",
            "1.2.3.4.5",
        ):
            assert kept in result.clean_text

        item_map = {item.entity_type: item for item in result.redacted_items}
        assert item_map["email"] == RedactedItem("email", "[REDACTED_EMAIL]", 1)
        assert item_map["phone"] == RedactedItem("phone", "[REDACTED_PHONE]", 7)
        assert item_map["ip"] == RedactedItem("ip", "[REDACTED_IP]", 2)

    def test_spaced_phone_does_not_corrupt_adjacent_ips_or_cross_lines(self) -> None:
        # Hai địa chỉ IPv4 đứng sát nhau cách bằng khoảng trắng phải đều được nhận diện là IP, không bị SĐT ăn nhầm
        ip_pair = "Nodes: 192.0.2.10 198.51.100.25"
        ip_res = classify_and_redact("IP_PAIR", ip_pair)
        assert ip_res.classification == "redacted"
        assert ip_res.clean_text == "Nodes: [REDACTED_IP] [REDACTED_IP]"
        assert ip_res.redacted_items == [RedactedItem("ip", "[REDACTED_IP]", 2)]

        # Các số tách trên nhiều dòng khác nhau không được gộp thành một SĐT
        multiline_numbers = "0\n9\n1\n8\n2\n3\n4\n5\n6\n7"
        ml_res = classify_and_redact("MULTILINE_NUM", multiline_numbers)
        assert ml_res.classification == "safe"
        assert ml_res.clean_text == multiline_numbers

    def test_detailed_redaction_log_positions_and_zero_leakage(
        self, caplog: pytest.LogCaptureFixture, tmp_path: Path
    ) -> None:
        raw_api_key = "sk-mock-secret999888"
        raw_password = "SuperMockPassword999!"
        raw_email = "leak.check@example.com"
        raw_phone = "+84 901 234 567"
        raw_ip = "192.0.2.10"
        log_jsonl_path = tmp_path / "redaction_log.jsonl"

        pii_text = f"Dòng 1: mail {raw_email}\nDòng 2: phone {raw_phone} và IP {raw_ip}"

        with caplog.at_level(logging.INFO):
            res_key, log_key = classify_and_redact_with_log(
                "LOG_01", f"key = {raw_api_key}", log_path=log_jsonl_path
            )
            res_pwd, log_pwd = classify_and_redact_with_log(
                "LOG_02", f"password={raw_password}", log_path=log_jsonl_path
            )
            res_pii, log_pii = classify_and_redact_with_log(
                "LOG_03", pii_text, log_path=log_jsonl_path
            )

        # Kiểm tra chi tiết log của mẫu redacted: đủ loại, số lượng, vị trí (line/start/end), placeholder, quyết định
        assert log_pii["sample_id"] == "LOG_03"
        assert log_pii["classification"] == "redacted"
        assert log_pii["decision"] == "redact_and_continue"
        assert log_pii["should_stop"] is False
        assert log_pii["total_replacements"] == 3

        pii_items_by_type = {item["entity_type"]: item for item in log_pii["items"]}
        assert pii_items_by_type["email"]["placeholder"] == "[REDACTED_EMAIL]"
        assert pii_items_by_type["email"]["count"] == 1
        email_pos = pii_items_by_type["email"]["positions"][0]
        assert email_pos["line"] == 1
        assert pii_text[email_pos["start"] : email_pos["end"]] == raw_email

        assert pii_items_by_type["phone"]["placeholder"] == "[REDACTED_PHONE]"
        phone_pos = pii_items_by_type["phone"]["positions"][0]
        assert phone_pos["line"] == 2
        assert pii_text[phone_pos["start"] : phone_pos["end"]] == raw_phone

        assert pii_items_by_type["ip"]["placeholder"] == "[REDACTED_IP]"
        ip_pos = pii_items_by_type["ip"]["positions"][0]
        assert ip_pos["line"] == 2
        assert pii_text[ip_pos["start"] : ip_pos["end"]] == raw_ip

        # Kiểm tra chi tiết log của mẫu blocked
        assert log_key["decision"] == "block"
        assert log_key["should_stop"] is True
        assert log_key["items"][0]["entity_type"] == "api_key"
        assert log_key["items"][0]["placeholder"] == "[REDACTED_API_KEY]"
        assert len(log_key["items"][0]["positions"]) == 1

        # Kiểm tra file JSONL redaction log
        jsonl_text = log_jsonl_path.read_text(encoding="utf-8")
        jsonl_rows = [json.loads(line) for line in jsonl_text.strip().splitlines()]
        assert len(jsonl_rows) == 3
        assert [row["decision"] for row in jsonl_rows] == [
            "block",
            "block",
            "redact_and_continue",
        ]

        # Kiểm tra structured JSON được ghi vào Python logging (caplog)
        redaction_log_records = [
            rec.getMessage()
            for rec in caplog.records
            if rec.getMessage().startswith("REDACTION_LOG ")
        ]
        assert len(redaction_log_records) == 3
        parsed_last_log = json.loads(redaction_log_records[-1].removeprefix("REDACTION_LOG "))
        assert parsed_last_log["sample_id"] == "LOG_03"
        assert parsed_last_log["decision"] == "redact_and_continue"

        # Kiểm tra báo cáo JSON phục vụ reports/redaction_report.json
        report_file = save_redaction_report(
            [res_key, res_pwd, res_pii],
            tmp_path / "redaction_report.json",
            log_entries=[log_key, log_pwd, log_pii],
        )
        assert report_file.exists()
        raw_report_text = report_file.read_text(encoding="utf-8")

        # Tuyệt đối KHÔNG lộ bất kỳ nguyên văn secret/PII nào trong clean_text, caplog, JSONL, hay JSON report
        all_outputs = "\n".join(
            [
                res_key.clean_text,
                res_pwd.clean_text,
                res_pii.clean_text,
                res_key.reason,
                res_pwd.reason,
                res_pii.reason,
                caplog.text,
                jsonl_text,
                raw_report_text,
            ]
        )
        for sensitive in (raw_api_key, raw_password, raw_email, raw_phone, raw_ip):
            assert sensitive not in all_outputs

        report_data = build_redaction_report(
            [res_key, res_pwd, res_pii], log_entries=[log_key, log_pwd, log_pii]
        )
        assert report_data["total_samples"] == 3
        assert report_data["summary"] == {"safe": 0, "redacted": 1, "blocked": 2}
        assert report_data["entity_totals"]["api_key"] == 1
        assert report_data["entity_totals"]["password"] == 1
        assert report_data["entity_totals"]["email"] == 1
        assert report_data["entity_totals"]["phone"] == 1
        assert report_data["entity_totals"]["ip"] == 1
        assert report_data["entries"][2]["decision"] == "redact_and_continue"
        assert "positions" in report_data["entries"][2]["redacted_items"][0]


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

        statuses = [s["expected_status"] for s in MANIFEST_SAMPLES]
        assert statuses.count("safe") == 3
        assert statuses.count("redacted") == 4
        assert statuses.count("blocked") == 3

        for entry in MANIFEST_SAMPLES:
            assert entry["expected_status"] == entry["expected_classification"]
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
        expected_status = sample_meta["expected_status"]
        raw_text = (SAMPLES_DIR / sample_meta["file"]).read_text(encoding="utf-8")

        # Bước 1: Input Guard
        guard_res = check_input(raw_text)
        assert guard_res.passed is True

        # Bước 2: Classifier & Redactor + Redaction Log
        redact_res, log_entry = classify_and_redact_with_log(
            sample_id, raw_text, guard_result=guard_res
        )

        assert redact_res.sample_id == sample_id
        assert redact_res.classification == expected_status
        assert redact_res.should_stop is sample_meta["should_stop"]
        assert log_entry["classification"] == expected_status
        assert log_entry["should_stop"] is sample_meta["should_stop"]

        detected_types = {item.entity_type for item in redact_res.redacted_items}
        expected_types = set(sample_meta["expected_entities"])
        assert detected_types == expected_types

        if expected_status == "safe":
            assert redact_res.clean_text == raw_text
            assert redact_res.redacted_items == []
            assert redact_res.should_stop is False
            assert log_entry["decision"] == "allow"

        elif expected_status == "redacted":
            assert redact_res.should_stop is False
            assert redact_res.clean_text != raw_text
            assert log_entry["decision"] == "redact_and_continue"
            # Đảm bảo toàn bộ PII đã bị che sạch khỏi clean_text
            for rule in REDACT_RULES:
                assert rule.pattern.findall(redact_res.clean_text) == [], (
                    f"Mẫu {sample_id} vẫn còn sót {rule.entity_type} chưa được che!"
                )
            for item in redact_res.redacted_items:
                assert item.placeholder in redact_res.clean_text
                assert item.count >= 1
            for logged_item in log_entry["items"]:
                assert len(logged_item["positions"]) == logged_item["count"]

        elif expected_status == "blocked":
            assert redact_res.should_stop is True
            assert redact_res.clean_text == ""
            assert log_entry["decision"] == "block"
            for item in redact_res.redacted_items:
                assert item.count >= 1
            for logged_item in log_entry["items"]:
                assert len(logged_item["positions"]) == logged_item["count"]

    def test_all_blocked_samples_stop_pipeline_before_llm_step(self) -> None:
        """Chứng minh 100% mẫu blocked dừng pipeline ngay tại Bước 2, không gọi LLM."""
        mock_llm_call = MagicMock(name="call_llm")
        blocked_samples = [
            s for s in MANIFEST_SAMPLES if s["expected_status"] == "blocked"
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
                assert redact_res.classification == "blocked"
                assert redact_res.clean_text == ""
                stopped_count += 1
                continue

            # Bước gửi lên LLM không bao giờ được phép thực thi với mẫu blocked
            mock_llm_call(sample_id, redact_res.clean_text)

        assert stopped_count == len(blocked_samples)
        mock_llm_call.assert_not_called()
