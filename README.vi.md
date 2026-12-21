# workspace-folder-ledger

[English](README.md) | **Tiếng Việt**

Bộ công cụ **sổ cái kiểm toán thư mục SQLite WAL theo kiến trúc 4 tầng**, **bảo vệ liên kết tượng trưng / NTFS Junction**, **cách ly 0-Delete có hoàn tác 1 lệnh**, **kiểm tra và viết lại đồ thị liên kết Markdown**, **xuất báo cáo Excel tổng hợp 5 cột (4 trang tính)**, kèm **CLI** và **MCP Server 6 công cụ** — đóng gói cùng kỹ năng quy hoạch thư mục Tầng 3 (`skills/folder/`).

---

## Cấu Trúc 4 Tầng

| Tầng | Đường Dẫn | Vai Trò |
| :---: | :--- | :--- |
| **Tầng 0** | `${PLUGIN_DATA}` (ngoài `.git/`) | Lưu cơ sở dữ liệu SQLite WAL (`folder_ledger.db`), bản sao lưu và nhật ký tùy chọn. |
| **Tầng 1** | `skills/folder-ledger/scripts/core_engine/` | Lõi xử lý xác định bằng Python: sổ cái chỉ ghi nối đuôi, khóa chống hạ cấp kết luận `L4..L1`, kiểm tra neo sống, giải `realpath` cho Junction/symlink, cách ly SHA-256, viết lại liên kết Markdown và xuất Excel 5 cột. |
| **Tầng 2A** | `skills/folder-ledger/scripts/` | `folder_ledger_cli.py` (6 họ lệnh chính + 18 bí danh tương thích) và `folder_ledger_mcp_server.py` (6 công cụ MCP stdio allowlist). |
| **Tầng 2B** | `skills/folder-ledger/SKILL.md` + manifest gốc | Sổ tay vận hành công cụ, schema, `plugin.json`, `mcp_config.json`, `rules/AGENTS.md`. Dùng chung cho nhiều kỹ năng Tầng 3. |
| **Tầng 3** | `skills/folder/` | Bộ quy chuẩn quản trị và quy hoạch cây thư mục độc lập kèm lớp chuyển tiếp `hygiene_runner.py`. |

---

## Tính Năng Chính

- **Sổ cái kiểm toán SQLite WAL không xóa (`0` lệnh `DELETE`):** Tách `physical_path` khỏi `logical_cluster` để chống đếm trùng, khóa bảo vệ các mục đã xác minh `L4` (`MONOTONIC_DEPTH_VIOLATION`), tách biệt dung lượng ước tính và dung lượng sạch `L4` (`KEEP_SSOT => 0`).
- **Bảo vệ neo sống & Junction/Symlink:** Giải đường dẫn thật để không đếm trùng dung lượng liên kết tượng trưng (`= 0 B`), chặn cách ly nếu chạm mục đang hoạt động hoặc thư mục mảnh âm thanh chưa có tệp gộp hợp lệ (`PREFLIGHT_SAFETY_GATE_BLOCKED`).
- **Cách ly 0-Delete & hoàn tác an toàn:** Di dời vào `Archive/Quarantine/<timestamp>/` kèm mã băm SHA-256 trong `manifest.json`; hoàn nguyên bằng `relocate rollback`.
- **Đồ thị liên kết Markdown:** Phát hiện liên kết nội bộ gãy, tách riêng cảnh báo tham khảo ngoài qua `external_ref_rules.json` và tự động viết lại đường dẫn khi di dời thư mục.
- **Xuất báo cáo Excel tổng hợp 5 cột (4 trang tính):** Dùng `openpyxl` sinh `01_Executive_Dashboard`, `02_Directory_Audit_Detail`, `03_File_Level_Detail`, `04_Security_Alerts_P0` kèm công thức sống `=SUM`/`=COUNTIF`/`=SUMIF` và tự che khóa bí mật `[REDACTED_SECRET]`.
- **Tùy biến theo từng dự án:** Khai báo quy tắc thư mục qua `.folder-ledger.json` ở gốc workspace mà không cần sửa mã nguồn.

---

## Bắt Đầu Nhanh

```bash
# Cài làm Plugin Antigravity
git clone https://github.com/minhgssp/workspace-folder-ledger ~/.gemini/config/plugins/workspace-folder-ledger
python -m pip install -r ~/.gemini/config/plugins/workspace-folder-ledger/requirements.txt

# Kiểm tra sức khỏe sổ cái ngoài .git/
python skills/folder-ledger/scripts/folder_ledger_cli.py doctor inspect --json

# Kiểm kê thư mục chỉ-đọc và xuất Excel 5 cột
python skills/folder-ledger/scripts/folder_ledger_cli.py scan machine \
  --target ./my-workspace --export-xlsx ./tmp/audit.xlsx --json

# Chạy toàn bộ bộ kiểm thử tự động & tự kiểm MCP server
pytest -p no:asyncio skills/folder-ledger/tests skills/folder/tests
python skills/folder-ledger/scripts/folder_ledger_mcp_server.py --self-test --json
```

## Giấy Phép

[MIT](LICENSE)
