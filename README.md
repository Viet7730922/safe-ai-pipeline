# Safe AI Coding Assistant Pipeline

Hệ thống CLI điều phối trợ lý lập trình AI an toàn gồm **8 bước end-to-end** (Input Guard → Classify & Redact → Prompt Builder → Prompt Library → Multi-Model Runner → JSON Schema Validator → QA/QC Gate → Audit & Attribution), áp dụng cho bài toán nghiệp vụ **Discount Calculator (VN)**.

- **Nhóm thực hiện (4 thành viên):** Gia (TV1) · Trí (TV2) · Nam (TV3) · Việt (TV4)
- **Công nghệ:** Python 3.11+, CLI (`argparse`), `pytest`, `jsonschema`, `PyYAML`, `python-dotenv`, `requests`, so sánh ≥ 2 LLM models (Gemini API / Ollama local)

---

## 1. Mục tiêu & Nghiệp vụ (Discount Use Case)

### Bước 0 — User Stories & Backlog
- **US-01 (An toàn đầu vào):** Là lập trình viên, tôi muốn hệ thống tự động chặn đầu vào rỗng/vượt giới hạn token, che PII (email, SĐT, IPv4) và **dừng ngay lập tức** khi phát hiện secret (API key, password, private key) để không bao giờ gửi dữ liệu nhạy cảm lên LLM.
- **US-02 (Prompt chuẩn hóa & so sánh Model):** Là nhóm kỹ thuật, tôi muốn dùng thư viện prompt có phiên bản (`v1` vs `v2`) theo chuẩn `Role / Context / Task` và chạy so sánh ≥ 2 LLM models với đầy đủ số liệu latency/token.
- **US-03 (Kiểm định đầu ra & Nghiệp vụ):** Là người kiểm thử, tôi muốn ép đầu ra tuân thủ JSON Schema (phân loại đủ 4 lỗi kèm retry giới hạn → `Reject`) và chấm tự động code AI sinh ra bằng bộ Discount Test Oracle an toàn (AST, không dùng `exec()`) với nhãn `Accept / Fix / Reject`.
- **US-04 (Truy vết & Bằng chứng tự sinh):** Là Tech Lead, tôi muốn chạy trọn vẹn 8 bước chỉ bằng **1 câu lệnh CLI**, ghi đủ Audit & AI Attribution log và tự động xuất đủ 5 tệp báo cáo vào `reports/`.

### Quy tắc nghiệp vụ Discount Use Case (Test Oracle)
| Giá trị đơn hàng (`order_amount`) | Mức giảm giá cơ bản |
| --- | ---: |
| `< 1.000.000` VND | `0%` |
| `1.000.000` đến `< 5.000.000` VND | `5%` |
| `5.000.000` đến `< 10.000.000` VND | `10%` |
| `≥ 10.000.000` VND | `15%` |

- **Ngày lễ (`01/01`, `30/04`, `01/05`, `02/09`):** cộng thêm `+5%` **chỉ khi đơn hàng ≥ 1.000.000 VND**.
- **Trần giảm giá (Cap):** tối đa `18%` (ví dụ đơn `10.000.000` vào ngày lễ: `15% + 5% = 20%` → chặn còn `18%`).
- **Làm tròn:** làm tròn xuống (round down) đến hàng đồng.
- **Giá trị âm (`< 0`):** bắt buộc raise `ValueError`.
- **19 ca kiểm thử mốc biên** trong `src/qa/discount_oracle.py` phủ đủ: `0`, `999.999`, `999.999` (ngày lễ), `1.000.000`, `1.000.001`, `4.999.999`, `5.000.000`, `5.000.001`, `9.999.999`, `10.000.000`, `10.000.001`, đủ 4 ngày lễ, vượt cap `18%` và số âm (`-1`, `-1.000.000`).

---

## 2. Kiến trúc hệ thống (8 Bước)

```mermaid
flowchart TD
    IN["Developer Request (CLI: generate / debug / review)"] --> S1["Bước 1: Input Guard\n(Kiểm tra rỗng & giới hạn token)"]
    S1 -- "Fail" --> STOP1["Dừng sớm (stopped_early=True)\nReject → Bước 8 Audit Log"]
    S1 -- "Pass" --> S2["Bước 2: Classify & Redact\n(safe / redacted / blocked)"]
    S2 -- "Blocked\n(API key, Password, Private Key)" --> STOP2["Dừng ngay tại Bước 2\nKHÔNG gọi LLM → Reject → Audit Log"]
    S2 -- "Safe / Redacted\n(Che Email, SĐT, IPv4)" --> S34["Bước 3 & 4: Prompt Builder & Library\n(Role / Context / Task · YAML v1/v2 + Schema)"]
    S34 --> S5["Bước 5: Model Runner\n(Gọi ≥ 2 LLM models · đo latency & token)"]
    S5 --> S6["Bước 6: Structured Output Validator\n(JSON Schema · 4 lỗi: syntax/missing_field/enum/length)"]
    S6 -- "Invalid JSON & còn lượt retry" --> S5
    S6 -- "Hết retry hoặc lỗi model" --> REJ["Bỏ qua QA Gate\nDecision: Reject"]
    S6 -- "Valid JSON" --> S7["Bước 7: QA/QC Gate\n(AST Syntax + 19 ca Discount Oracle)\nNhãn: Accept / Fix / Reject"]
    S7 --> S8["Bước 8: Audit & Attribution + Report Generator\n(reports/: 5 tệp evidence tự sinh)"]
    REJ --> S8
```

### Cấu trúc thư mục & Phân vai 4 thành viên

| Thành viên | Vai trò & Bước Pipeline | Thư mục / File sở hữu |
| --- | --- | --- |
| **Gia (TV1)** | Security & Input Lead (Bước 1–2) | `src/guard/`, `src/redact/`, `samples/` (10 mock samples `S01–S10` + manifest), `tests/test_guard_redact.py`, `demo_ui.py` |
| **Trí (TV2)** | Prompt & Model Lead (Bước 3–5) | `src/prompt/`, `src/runner/`, `prompts/` (6 YAML templates `v1`/`v2`), `tests/test_prompt_runner.py` |
| **Nam (TV3)** | Validation & QA/QC Lead (Bước 6–7) | `schemas/coding_response.schema.json`, `src/validator/`, `src/qa/`, `tests/test_validator_qa.py` |
| **Việt (TV4)** | Tech Lead, Orchestrator & Release (Bước 8, CLI, Reports, Docs) | `main.py`, `src/contracts.py`, `src/pipeline.py`, `src/audit/`, `tests/test_pipeline_e2e.py`, `README.md`, `requirements.txt`, `.env.example`, `.gitignore` |

---

## 3. Hướng dẫn cài đặt & Chạy 1 lệnh (Setup & Quickstart)

### Bước 1: Clone repo & tạo môi trường ảo
```bash
git clone https://github.com/Viet7730922/safe-ai-pipeline.git
cd safe-ai-pipeline

python -m venv .venv
# Windows (PowerShell):
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -r requirements.txt
```

### Bước 2: Cấu hình biến môi trường (`.env`)
Copy file mẫu `.env.example` thành `.env` (file `.env` đã bị chặn trong `.gitignore`, tuyệt đối không commit):
```bash
cp .env.example .env
```
Điền API key và chọn ≥ 2 model trong `.env` (có thể dùng 2 model Gemini khác nhau chỉ với 1 `GEMINI_API_KEY`, hoặc kết hợp 1 model Gemini + 1 model Ollama local):
```env
GEMINI_API_KEY=your_real_gemini_api_key
PRIMARY_MODEL=gemini-3.1-flash-lite
SECONDARY_MODEL=gemini-3.5-flash-lite
MAX_INPUT_TOKENS=4000
MAX_JSON_RETRIES=2
```
Cặp model thực tế dùng để chạy benchmark nghiệm thu là `gemini-3.1-flash-lite` và `gemini-3.5-flash-lite` (cả hai đều phản hồi ổn định, tốc độ nhanh và phù hợp để đối chiếu chênh lệch latency/token giữa hai thế hệ model). Pipeline gọi cả hai model trong mỗi lượt chạy, không dùng model phụ như cơ chế fallback. Đây chỉ là cấu hình mẫu trong README; hãy cập nhật `.env` riêng nếu muốn dùng cặp model khác (hoặc kết hợp Ollama local).

### Bước 3: Chạy toàn bộ bộ kiểm thử tự động (`pytest`)
```bash
pytest -v
```
*(Toàn bộ **205 unit & E2E tests** của cả 4 thành viên chạy offline không cần API key và phải pass 100%, bao gồm bộ kiểm thử nâng cao cho PII/secret bị làm rối khoảng trắng ở Bước 2.)*

### Bước 4: Chạy Pipeline bằng 1 lệnh CLI duy nhất

**1. Chạy 1 mẫu cụ thể (`run`):**
```bash
# Chạy live với 2 LLM thật trong .env:
python main.py run --sample S01

# Hoặc chạy chế độ offline (--mock) không cần API key:
python main.py run --sample S01 --mock

# Hoặc truyền trực tiếp văn bản yêu cầu:
python main.py run --input "Viết hàm tính chiết khấu đơn hàng theo bậc và ngày lễ." --task generate --mock
```

**2. Chạy toàn bộ Benchmark 10 samples + So sánh ≥ 2 models + Prompt `v1` vs `v2` (`benchmark`):**
```bash
# Chạy với 2 LLM thật và tự sinh trọn bộ 5 tệp báo cáo sạch trong reports/:
python main.py benchmark --fresh-audit

# Hoặc chạy kiểm thử nhanh offline (--mock):
python main.py benchmark --mock --fresh-audit
```
*(Mặc định `benchmark` giữ và ghi nối tiếp vào `reports/audit_log.jsonl`; truyền `--fresh-audit` để tạo mới log sạch cho đợt benchmark cuối.)*

---

## 4. Bộ 5 tệp Evidence tự sinh trong `reports/`

Toàn bộ các tệp trong `reports/` đều do `python main.py benchmark` tự động sinh ra (không viết tay hay chỉnh sửa thủ công):

1. **`reports/redaction_report.json`**: Thống kê phân loại đủ 10/10 samples (`safe` / `redacted` / `blocked`), số lượng thực thể đã che/chặn (chỉ ghi metadata + placeholder, tuyệt đối không lưu nguyên văn secret hay PII).
2. **`reports/json_validation_report.json`**: Tỷ lệ JSON hợp lệ, tổng số lần retry và thống kê đủ 4 loại lỗi (`syntax`, `missing_field`, `enum`, `length`).
3. **`reports/qa_report.json`**: Kết quả chấm Syntax & Logic (19 ca Discount Oracle) và phân bố nhãn `Accept / Fix / Reject` cho các lượt qua QA Gate (tách riêng các lượt lỗi trước QA vào `skipped_before_qa`).
4. **`reports/model_comparison.md`**: Bảng so sánh ≥ 2 LLM models (JSON valid rate, QA Accept/Fix/Reject, avg latency ms, avg input/output tokens), bảng so sánh prompt **Before/After (`v1` vs `v2`)** và kết quả từng mẫu.
5. **`reports/audit_log.jsonl`**: Nhật ký truy vết đầy đủ 100% lượt chạy (JSON Lines), gồm `run_id`, `timestamp` (chuẩn ISO-8601 theo múi giờ địa phương `+07:00`), `sample_id`, `classification`, `stopped_early`, `model_name`, `prompt_version`, `latency_ms`, `validation`, `qa`, `final_decision` và `attribution`.

---

## 5. Kịch bản Demo 3–5 phút (3 tình huống: Safe / Redacted / Blocked)

Nhóm hỗ trợ **2 cách demo trực tiếp** (đều chỉ dùng 1 câu lệnh):

- **Cách 1 — Demo tương tác bằng giao diện PowerShell ANSI TUI (`demo_ui.py`):**
  ```bash
  python demo_ui.py
  ```
  Menu trực quan gồm đủ 6 kịch bản: `[1] SAFE`, `[2] REDACTED` (Email/SĐT/IP), `[3] REDACTED OBFUSCATED` (PII chèn khoảng trắng), `[4] BLOCKED` (API key/Password), `[5] Tự nhập prompt & chọn task (generate/debug/review)`, `[6] Chạy nhanh Unit Test TV1`, và `[M]` chuyển nhanh LIVE / MOCK.

- **Cách 2 — Demo từng tình huống bằng CLI 1 lệnh (`main.py`):** (thêm `--mock` nếu demo offline không có mạng):

1. **Tình huống 1 — `safe` (`S01`):** Input sạch yêu cầu sinh hàm tính giảm giá.
   ```bash
   python main.py run --sample S01
   ```
   - **Kết quả kỳ vọng:** `class=safe`, `stopped=False`, đi qua đủ 8 bước trên cả 2 models, `json=PASS`, `qa=19/19 (Accept)`, `decision=Accept`, ghi log vào `reports/audit_log.jsonl`.

2. **Tình huống 2 — `redacted` (`S04` hoặc `S07`):** Input chứa PII giả lập (`user@example.com`, SĐT, IPv4 TEST-NET `192.0.2.x`).
   ```bash
   python main.py run --sample S07
   ```
   - **Kết quả kỳ vọng:** `class=redacted`, `stopped=False`, toàn bộ email/SĐT/IP được thay bằng `[REDACTED_EMAIL]`, `[REDACTED_PHONE]`, `[REDACTED_IP]` **trước khi vào Prompt Builder & LLM**, sau đó chạy tiếp đến Bước 8 và ghi redaction log.

3. **Tình huống 3 — `blocked` (`S08`, `S09` hoặc `S10`):** Input chứa secret giả lập (`sk-mock-...`, `password=...`, `BEGIN PRIVATE KEY`).
   ```bash
   python main.py run --sample S08
   ```
   - **Kết quả kỳ vọng:** `class=blocked`, `stopped=True`, **dừng ngay tại Bước 2**, `model=none`, `json=SKIP`, `qa=SKIP`, `decision=Reject` — tuyệt đối không phát sinh lời gọi LLM.

---

## 6. Bảng AI Attribution

Mọi lượt chạy của hệ thống đều ghi tự động `AttributionInfo` (`tool`, `model`, `prompt_version`, `purpose`, `human_written_or_edited`) vào `reports/audit_log.jsonl`. Trong quá trình xây dựng dự án, nhóm sử dụng công cụ AI minh bạch như sau:

| Công cụ / Model | Mục đích sử dụng | Phần AI hỗ trợ sinh | Phần thành viên thiết kế, chỉnh sửa & kiểm chứng |
| --- | --- | --- | --- |
| **Antigravity / Gemini** | Hỗ trợ khởi tạo khung dự án, gợi ý cấu trúc code, viết test mẫu và tài liệu | Đề xuất khung `pipeline.py`, `report_generator.py`, CLI `main.py`, unit/E2E test boilerplate và nháp `README.md` | Nhóm tự chốt `src/contracts.py`, quy chuẩn Code Ownership, review từng PR, sửa lỗi đường dẫn `DEFAULT_LOG_PATH`, chuẩn hóa timestamp múi giờ địa phương, tách `skipped_before_qa` khỏi QA `Reject`, thêm cơ chế giữ lịch sử audit / `--fresh-audit`, kiểm thử 205/205 `pytest` và chạy nghiệm thu với 2 LLM thật |
| **Gemini API (`gemini-3.1-flash-lite`, `gemini-3.5-flash-lite`) & Ollama (`qwen3.5:4b`)** | Model mục tiêu được gọi ở Bước 5 của pipeline để sinh/review/debug code Discount Use Case | Sinh JSON chứa mã Python hàm `calculate_discount` và phần giải thích (`explanation`) | Toàn bộ đầu ra AI không được tin dùng trực tiếp: bắt buộc qua JSON Schema Validator (Bước 6) và bộ kiểm định AST + 19 ca Discount Oracle (Bước 7) trước khi gắn nhãn `Accept / Fix / Reject` |

---

## 7. An toàn & Quy tắc bảo mật

- **Chỉ dùng mock data:** Toàn bộ 10 mẫu trong `samples/` dùng dữ liệu giả lập rõ ràng (`sk-mock-...`, `user@example.com`, `192.0.2.x`), không chứa thông tin mật hay dữ liệu thật.
- **Bảo vệ API key:** `.env`, `*.key`, `*.pem`, `secrets/` được chặn ngay từ `.gitignore`; code chỉ đọc key qua `os.getenv()`.
- **Không thực thi mã AI tùy ý:** `src/qa/qa_gate.py` phân tích và diễn giải tập con Python an toàn bằng `ast`, tuyệt đối không gọi `exec()` / `eval()` trực tiếp lên mã do LLM sinh ra.
