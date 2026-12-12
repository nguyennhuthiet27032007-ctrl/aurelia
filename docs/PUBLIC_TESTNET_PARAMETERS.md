# PUBLIC_TESTNET_PARAMETERS.md — Tham số Public Testnet ĐỀ XUẤT (chưa phê duyệt)

Status: **PROPOSED — mọi giá trị dưới đây cần owner phê duyệt trước khi dùng.**
Chưa có testnet công khai nào được mở từ các giá trị này, chưa có genesis
testnet chính thức nào được tạo/đóng băng, và chúng không xuất hiện trong
bất kỳ bản phát hành binary công khai nào. Code hiện chứa các giá trị này
chỉ để cơ chế network separation (magic/prefix/genesis/storage/handshake)
được triển khai và kiểm thử trong môi trường cách ly.

## Giá trị đề xuất trong code (`make_testnet()`, `src/consensus/params.cpp`)

| Tham số | Đề xuất | Trạng thái |
|---|---|---|
| `chain_id` | 3 | PROPOSED |
| `network_name` | `testnet` | PROPOSED |
| `network_magic` | `0x54525541` ("AURT") | PROPOSED, cần owner chốt |
| `address_prefix` | `aut1` | PROPOSED, cần owner chốt |
| `genesis_timestamp` | 1767225600 (2026-01-01T00:00:00Z) | PROPOSED |
| `pow_limit` / `initial_target` | 2 byte 0 đầu + toàn 0xff (~2^496, đào bằng CPU được) | PROPOSED |
| `min_target` | `pow_limit / 2^32` (cùng công thức mainnet) | theo pow_limit |
| `allow_legacy_signatures` | false (chỉ ML-DSA-65 như mainnet) | đề xuất |
| `default_p2p_port` / `default_rpc_port` | 19331 / 19332 | PROPOSED |
| `default_data_dir` | `testnet` | PROPOSED |
| Genesis hash suy ra từ các giá trị trên | `577c9a2e…` (xem mục dưới) | **CHƯA đóng băng** |

## Genesis hash hiện tại suy ra từ code

```
aurelia --network testnet info      (hoặc: aurelia info 3)
genesis=577c9a2e9d45889156074cf5e108295c3c173873d6c1445f6177ae424bd9aa8a7a9f2730689beeb39977ea1947e8bb74e3d3b3e35de27abd47f482d620c1bc16
```

Giá trị này thay đổi nếu bất kỳ tham số đề xuất nào ở trên thay đổi.
Nó là đầu ra kiểm thử của cơ chế, **không phải** genesis testnet chính thức.

## Việc owner cần phê duyệt trước khi mở Public Testnet

1. Toàn bộ bảng tham số trên (đặc biệt magic, prefix, genesis timestamp, initial target).
2. Thời điểm tạo genesis chính thức + người tạo + cách công bố/hash để cộng đồng tái lập.
3. Seed nodes: số lượng, nhà khai thác độc lập, identity fingerprint để pin strict,
   và (nếu có) DNS seed + domain.
4. Cổng mặc định và quy ước thư mục dữ liệu cho operator.
5. Chính sách faucet (giới hạn phát, chống lạm dụng) và explorer công khai.
6. Tiêu chí đóng giai đoạn testnet và xử lý chain testnet sau khi mainnet launch.

## Đối chiếu với mainnet hiện hữu (không thay đổi ở F50)

| | Mainnet | Regtest |
|---|---|---|
| chain_id | 1 | 2 |
| magic | `0x31525541` ("AUR1") | `0x32474552` ("REG2", nội bộ) |
| prefix | `aur1` | `aur1` |
| genesis timestamp | 1735689600 | 1735689600 |
| genesis hash | `416a1853…` (pin trong test) | `226f65f5…` (pin trong test) |

Mainnet genesis và consensus parameters không bị F50 sửa đổi.

## Runbook mở Public Testnet (chuẩn bị phát hành — chờ owner kích hoạt)

Trạng thái chuẩn bị tính đến v1.0.0-rc1: **mọi bước dưới đây đã sẵn sàng
trong code/scripts; chưa bước nào được thực thi trên mạng thật.** Việc
còn lại thuần là quyết định/ký của owner (mục "Việc owner cần phê duyệt"
ở trên):

1. **Chốt tham số**: rà soát bảng tham số; chạy
   `python3 scripts/genesis_tool.py validate` (phải PASS) và
   `python3 scripts/genesis_tool.py show --binary <aurelia>` để đối chiếu
   với code (code thắng khi lệch).
2. **Đóng băng genesis**: ghi các trường phê duyệt thành `APPROVED` trong
   bản params JSON của operator rồi chạy
   `python3 scripts/genesis_tool.py freeze --params <file> --output <manifest> --owner-approved`.
   Tool từ chối (exit 3) khi còn bất kỳ trường PROPOSED nào. Công bố
   manifest + genesis hash để cộng đồng tái lập độc lập.
3. **Seed nodes**: `scripts/bootstrap_node.sh <workdir>` tạo cấu trúc +
   `seed-node.env` (quyền 600, không tự tạo khóa). Operator điền mạng/
   identity/peer, khởi động bằng `aurelia --network testnet serve 19331 <data>`
   (systemd mẫu: `ops/aurelia-node.service`). Đa dạng operator độc lập là
   yêu cầu bắt buộc trước khi công bố seed list.
4. **Faucet**: `scripts/faucet.py` mặc định dry-run (chỉ in lệnh sẽ chạy);
   phát thật cần đủ `--live` + `AURELIA_FAUCET_LIVE=1` + `--confirm-address`
   khớp chính xác, có rate-limit theo địa chỉ và trần `--max-amount`.
   Chạy thử toàn bộ bằng dry-run trên testnet riêng trước khi mở public.
5. **Công bố**: phát hành binaries v1.0.0-rc1 kèm `SHA256SUMS.txt`
   (hiện unsigned theo chính sách — chữ ký GPG chỉ khi owner cung cấp
   khóa chính thức), genesis hash đã đóng băng, danh sách seed, và kênh
   báo lỗi bảo mật riêng tư theo `SECURITY.md`.
6. **Vận hành**: backup/restore (`scripts/backup_node.sh`,
   `scripts/restore_node.sh`), monitoring (`scripts/monitor_node.py`,
   `ops/monitoring.md`), log rotation (`ops/logrotate-aurelia`).
