# OPERATIONS_RUNBOOK_F62.md — Vận hành node: vòng đời, giám sát, xử lý sự cố

Bổ sung thực thi cho `doc/OPERATIONS.md` và `docs/TESTNET_OPERATOR_GUIDE.md`
bằng script có trong repo tại F62. Mọi thao tác phá dữ liệu đều bị script
từ chối mặc định: không lệnh nào trong runbook này xóa thư mục dữ liệu
hiện có.

## 1. Khởi tạo seed node / full node mới

```bash
bash scripts/bootstrap_node.sh <workdir>        # data/, backups/, logs/, seed-node.env (600)
$EDITOR <workdir>/seed-node.env                 # network, identity, seeds, RPC TLS/token
aurelia --network testnet serve 19331 <workdir>/data
```
Identity ML-DSA-65 được tạo tự động lần đầu (file ở đường dẫn cấu hình);
bảo vệ như ví. Peer đầu tiên ở `tofu` được pin vào `<identity>.trust`;
seed công khai nên đổi sang `strict` sau khi nhận fingerprint out-of-band.

Thêm full node: lặp lại các bước trên ở máy/workdir khác, đặt
`AURELIA_SEED_PEERS` trỏ seed hiện hữu; node tự lưu peer book sau sync
thành công (`<storage>.peers`).

## 2. Bootstrap node mới từ seed

1. Đặt seed vào `AURELIA_SEED_PEERS` (định dạng `host:port` hoặc `[ipv6]:port`).
2. Khởi động; sync header-first từ seed; chainstate tự validate toàn bộ —
   không cần chép database của bất kỳ ai.
3. Xác nhận hội tụ: `GET /info` của node mới khớp height/tip với seed;
   đối chiếu thêm `utxodigest` qua CLI khi cần (phương pháp soak F57–F60).

## 3. Sao lưu & phục hồi database

```bash
# dừng node sạch (SIGINT) trước:
bash scripts/backup_node.sh <workdir>/data <workdir>/backups/<date-tag> [<identity_file>]
bash scripts/restore_node.sh <workdir>/backups/<date-tag> <storage_dir_moi>
```
Backup gồm LevelDB + `.peers/.mmr/.smt/.snapshot` và identity/trust (khi
được truyền), kèm `MANIFEST.sha256`. Restore từ chối thư mục đích khác
rỗng, từ chối khi bất kỳ sibling `.peers/.mmr/.smt/.snapshot` nào đã tồn
tại (F63), và kiểm tra manifest trước khi chép. Backup/restore đều từ
chối symlink trong cây dữ liệu. Kiểm chứng phục hồi định kỳ:
mở bản chép trên node thử, so `utxodigest`/manifest.

## 4. Restart sau crash

1. Khởi động lại cùng binary + cùng storage; LevelDB tự phục hồi nhật ký,
   lớp ứng dụng adopt-or-rebuild MMR/SMT/manifest theo checksum (F58).
2. Đối chiếu `/info`: height không thụt so với trước crash; tip khớp hoặc
   là hậu duệ trực tiếp; `spent_complete` nhất quán (xem ops/monitoring.md).
3. Nếu height thụt hoặc digest lệch: giữ nguyên thư mục, chuyển sang mục 6.

## 5. Theo dõi peer / block height / chain tip / disk

```bash
AURELIA_RPC_TOKEN=... python3 scripts/monitor_node.py \
  --rpc-url https://127.0.0.1:19332 --disk-path <workdir>/data \
  --state-file <workdir>/logs/monitor-state.json
```
Tần suất 30–60s qua cron/systemd timer. Exit 1 khi: thụt height so với
lần poll trước, chain_id/tip khác giá trị pin kỳ vọng, đĩa trống dưới 20%.
Peer/relay bất thường: poll thêm `/relaystats` (tỉ lệ compact fallback) và
`/mmrroot` theo `ops/monitoring.md`. Nhật ký xoay vòng bằng
`ops/logrotate-aurelia`.

## 6. Xử lý node bị lệch chain (off-chain / fork kéo dài)

1. Ghi nhận height+tip của node lệch và của seed/majority (đừng xóa gì).
2. Kiểm tra kết nối seed + peer logs (handshake fail, score exhaustion).
3. Khởi động lại; node tự sync/reorg theo chainwork. Lệch sau restart +
   sync mà vẫn không hội tụ: thu thập storage + logs để phân tích
   consensus (incident response, `doc/OPERATIONS.md`) trước khi thay thế
   bằng storage mới từ seed (qua mục 2).

## 7. Xử lý peer độc hại

- Tự động: peer bị trừ điểm và ngắt khi vi phạm; flood RPC bị 429/ban 60s.
- Thủ công nếu cần: chặn ở tầng mạng (firewall) cho IP lạm dụng dai dẳng;
  deny-list theo **pubkey** trong trust/identity cấu hình khi một identity
  đã xác thực nhưng phát tán dữ liệu xấu; seed quan trọng chuyển `strict`.
- Sau sự cố: ghi khối lượng/log vào nhật ký vận hành; không cần xóa pin
  nào hàng loạt (score là theo kết nối).

## 8. Xử lý sự cố khóa & wallet

- **Identity node nghi lộ**: tạo identity file mới cho node đó, phân phối
  pubkey mới out-of-band tới trust file của peer (strict), thu hồi pin cũ
  ở mọi nơi; node cũ không được dùng lại.
- **Ví**: dùng `wallet newenc` (mặc định testnet/mainnet là ML-DSA-65 theo
  chính sách mạng — F60); sao lưu bằng `wallet backup`, phục hồi bằng
  `wallet restore` trên máy mới. Mất file ví hoàn toàn = mất coin (hiện
  không có mnemonic; owner cần chốt chính sách khôi phục trước public).
- **Token RPC nghi lộ**: xoay `AURELIA_RPC_TOKEN` và restart RPC node.
- Không xuất khóa riêng qua RPC trong bất kỳ trường hợp nào (RPC là
  observer-only theo thiết kế).

## 9. Nâng cấp & rollback (nhắc lại từ OPERATIONS.md)

Backup (mục 3) → thay binary đã verify checksum/chữ ký → khởi động →
đối chiếu `/info`. Rollback bằng thư mục release cũ + backup trước nâng
cấp; format version tăng thì restore là bắt buộc.
