# TESTNET_LAUNCH_PREP_F62.md — Chuẩn bị Public Testnet (chưa triển khai công khai)

Status: **PREPARATION ONLY.** Chưa có Public Testnet được công bố, chưa có
genesis chính thức nào được tạo/đóng băng tại F62. Mọi giá trị mạng bên
dưới là **PROPOSED chờ chủ sở hữu phê duyệt** (`docs/PUBLIC_TESTNET_PARAMETERS.md`);
F62 chỉ hoàn thiện công cụ kiểm tra và vận hành độc lập được.

## 1. Genesis generation & parameter validation

- Công cụ: `scripts/genesis_tool.py` + `scripts/genesis-parameters.proposed.json`
  (chép đúng từ `make_testnet()` trong `src/consensus/params.cpp`).
- `validate` — kiểm tra cấu trúc + bất biến consensus (magic/prefix không
  trùng mainnet/regtest, `min_target == pow_limit/2^32`, không legacy
  signatures, emission `C(N)=S` nguyên, trần tx ≤ block, cổng phân biệt…).
  Bộ tham số đề xuất **PASS cấu trúc** nhưng kèm 10 cảnh báo phê duyệt.
- `show [--binary PATH]` — in tham số + genesis hash do binary suy ra
  (testnet hiện tại: `577c9a2e…bc16`, khớp `PUBLIC_TESTNET_PARAMETERS.md`).
  Đây là đầu ra kiểm thử cơ chế, **không phải genesis chính thức**.
- `freeze` — cổng thi hành bằng mã: từ chối (exit 3) khi bất kỳ approval
  nào còn PROPOSED; chỉ khi toàn bộ `APPROVED` + `--owner-approved` +
  có sẵn seed/checkpoint (launch gate, F63) mới ghi một *freeze manifest*
  JSON (params_sha256) — vẫn không tạo genesis block, và không bao giờ
  ghi đè manifest đã tồn tại. CI kiểm tra tính từ chối này mỗi lần chạy.
- Tự kiểm: `genesis_tool.py self-test` (12 mutation + ca JSON không phải
  object bị từ chối) — chạy trong CI job `linux-release`.

Việc tạo genesis chính thức sau khi đóng băng: build từ commit đã duyệt,
chạy `info` để lấy genesis hash, công bố kèm cách tái lập và nhiều
operator độc lập tái lập khớp trước khi seed node đầu tiên khởi động.

## 2. Network identity (đã có trong code, chờ phê duyệt giá trị)

Chain separation theo F50 (`docs/NETWORK_SEPARATION.md`): chain_id 3,
magic `0x54525541` ("AURT"), prefix `aut1`, data dir `testnet`, ports
19331/19332, storage đóng dấu chain_id và từ chối mở nhầm mạng, genesis
hash trong HELLO + AUTH2 transcript. Giá trị được owner chốt là điểm
đóng băng duy nhất; tool ở mục 1 kiểm tra việc chốt.

## 3. Seed-node & node deployment

- Cấu hình: `ops/seed-node.env.example` (đã có từ F61) —
  `AURELIA_NETWORK`, identity file, `AURELIA_SEED_PEERS`, mode tofu/strict,
  TLS RPC + token.
- Khởi tạo thư mục: `scripts/bootstrap_node.sh <workdir>` (F62) — tạo
  data/backups/logs + env 600, từ chối ghi đè cấu hình hiện có.
- systemd: mẫu `ops/aurelia-node.service` (thay placeholder người dùng/
  workdir, secrets chỉ nằm trong env file).
- Peerbook persist sau sync thành công + gossip học peer (đã VERIFIED
  cục bộ); DNS seed và danh sách seed cứng trong binary vẫn **MISSING**
  (blocker hạ tầng, xem §7).

## 4. Monitoring, logging, alerting

- Giám sát: `scripts/monitor_node.py` (F62) poll `/info`, phát hiện thụt
  height, lệch tip/chain_id kỳ vọng, đĩa dưới ngưỡng; kèm
  `ops/monitoring.md` (ngưỡng cho `/relaystats`, `/mmrroot`).
- Logging: journald qua systemd hoặc redirect ra `logs/`; mẫu xoay vòng
  `ops/logrotate-aurelia`.
- Alerting: monitor trả exit code phân biệt (0/1/2) để cron/systemd/
  watchdog bám vào; kênh thông báo (email/chat) là hạ tầng của operator.

## 5. Explorer & faucet

- Explorer: RPC observer đã có `/explorer` + `/block`, `/tx`, `/height`
  (read-only, TLS+token+rate-limit). Phơi ra công khai cần reverse-proxy
  + allowlist/rate-limit tầng ngoài — ghi nhận là việc triển khai, không
  phải viết lại node.
- Faucet: `scripts/faucet.py` (F62, sửa F63) — mặc định **dry-run**, live
  mode khóa ba lớp (`--live` + env + confirm-address khớp tuyệt đối), trần
  tiền/địa chỉ + cooldown lưu trong state file, gọi CLI `wallet send`
  không qua shell. Ví mã hóa chỉ mở được qua `--password-stdin` (bắt buộc
  kèm `--storage`; mật khẩu đọc từ prompt ẩn `-` của CLI, không qua argv).
  Chưa deploy; ví faucet và chính sách phát là blocker của chủ sở hữu (§7).

## 6. Backup, incident response (tóm tắt; chi tiết ở runbook F62)

Sao lưu: `scripts/backup_node.sh` (dừng sạch trước khi chép; gồm
peers/trust/identity khi truyền đường dẫn). Phục hồi:
`scripts/restore_node.sh` (từ chối ghi đè thư mục đích khác rỗng; xác
minh manifest trước khi chép). Sự cố khóa/ví, peer độc hại, node lệch
chain: `docs/OPERATIONS_RUNBOOK_F62.md`.

## 7. Việc CHƯA làm được / cần chủ sở hữu & hạ tầng

| Hạng mục | Trạng thái | Cần |
|---|---|---|
| Phê duyệt toàn bộ tham số testnet | PROPOSED | Chủ sở hữu ký duyệt bảng trong PUBLIC_TESTNET_PARAMETERS.md |
| Tạo & đóng băng genesis chính thức | bị cổng freeze chặn đúng thiết kế | Phê duyệt ở trên + người tạo + công bố hash |
| ≥2 seed node công khai 24/7 + nhà khai thác độc lập | MISSING (hạ tầng) | Máy chủ, domain/DNS seed (tùy chọn), fingerprint pin strict |
| Explorer công khai qua reverse proxy | IMPLEMENTED-UNVERIFIED (node) | TLS cert thật + proxy của operator |
| Faucet đang chạy | tool sẵn sàng, chưa deploy | Ví operator cấp vốn test + chính sách phát |
| Monitoring có người trực & kênh cảnh báo | script sẵn sàng | Hạ tầng giám sát của operator |
| Independent audit | chưa thực hiện | Đơn vị kiểm toán độc lập (hồ sơ: AUDITOR_HANDOFF_F62) |
| Khóa GPG phát hành | chưa cấu hình | Chủ sở hữu cung cấp khóa chính thức |

## 8. Điều kiện mở Public Testnet (đề xuất thứ tự)

1. Owner phê duyệt tham số → cập nhật JSON + docs, `freeze` qua cổng.
2. Tạo genesis từ commit đã duyệt; ≥2 operator độc lập tái lập genesis
   hash khớp; công bố.
3. Dựng seed node (mục 3) với pin strict phân phối out-of-band; diễn tập
   partition/kill-seed/fork có log.
4. Mở explorer read-only + faucet dry-run→live có giới hạn; monitor ở
   ≥2 node độc lập.
5. Công bố kênh báo cáo bảo mật + tiêu chí đóng testnet (theo owner).
