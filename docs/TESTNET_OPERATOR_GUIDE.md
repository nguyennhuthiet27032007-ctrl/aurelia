# TESTNET_OPERATOR_GUIDE.md — Vận hành node Aurelia (bản nháp cho Public Testnet)

Status: **DRAFT — tham số nhận diện testnet trong `docs/PUBLIC_TESTNET_PARAMETERS.md`
vẫn là PROPOSED chờ chủ sở hữu phê duyệt.** Tài liệu này mô tả quy trình vận
hành đã được kiểm chứng trên regtest/testnet cục bộ; chưa có mạng công khai
nào được mở từ hướng dẫn này.

## 1. Yêu cầu hệ thống tối thiểu (đã đo thực tế)

- CPU x86-64, RAM ≥ 2GB cho node đầy đủ quy mô testnet nhỏ; đĩa trống ≥ 10GB
  (LevelDB + snapshot + MMR/SMT files; xem mục 7 về tốc độ tăng trưởng).
- Mở cổng P2P đã chọn; RPC chỉ nên mở sau TLS + token (mục 5).

## 2. Khởi tạo node

```bash
# 1) Ví (dùng newenc cho mọi thứ ngoài regtest cục bộ)
aurelia --network testnet wallet newenc <wallet-path> [ed25519|mldsa]

# 2) Thư mục dữ liệu riêng cho từng mạng — KHÔNG dùng chung đường dẫn.
#    Node sẽ từ chối mở DB đã đóng dấu chain_id khác (network mismatch).
aurelia --network testnet serve <p2p-port> <storage-dir>
#    mặc định khi truyền port 0: dùng cổng đề xuất của mạng (19331 testnet)
```

Identity file (`AURELIA_NODE_IDENTITY_FILE`, mặc định `.aurelia-node-identity`)
là khóa ML-DSA-65 của node — bảo vệ như ví. Peer được pin ở chế độ `tofu`
mặc định (ghi vào `<identity>.trust` lần đầu); chuyển sang `strict` bằng
`AURELIA_PEER_AUTH_MODE=strict` sau khi đã trao đổi fingerprint thủ công.

## 3. Đồng bộ và seed

```bash
# Seed cho node mới: danh sách host:port (IPv6 đặt trong ngoặc: [::1]:19331),
# hostname/DNS đều phân giải được.
AURELIA_SEED_PEERS=seed1.example:19331,seed2.example:19331 \\
  aurelia --network testnet serve 0 <storage-dir>
```

Các peer được học thêm qua gossip và được persist vào `<storage>.peers`
sau khi sync thành công; node tự dial lại mỗi 15s. Trước khi tin một seed
lạ ở chế độ strict, hãy đối chiếu genesis hash của nó:

```bash
aurelia --network testnet info           # genesis=... của mạng
aurelia --network testnet witness <host> <port> <txid-hex> <index>
# in ra network/chain_id/root/height/present/proof_bytes/verified
```

## 4. Kiểm tra sức khỏe node

```bash
# RPC (yêu cầu token nếu đã cấu hình AURELIA_RPC_TOKEN):
curl -H "Authorization: Bearer $AURELIA_RPC_TOKEN" https://<node>:19332/info
curl -H "Authorization: Bearer $AURELIA_RPC_TOKEN" https://<node>:19332/relaystats
curl -H "Authorization: Bearer $AURELIA_RPC_TOKEN" https://<node>:19332/mmrroot
# CLI tương đương, không cần RPC:
aurelia --network testnet stats <storage-dir>
aurelia --network testnet utxodigest <storage-dir>
```

`relaystats` cho biết compact attempts/success/fallbacks và số tx kéo qua
inventory; `mmrroot` cho root MMR/SMT (thông tin, không phải consensus).

## 5. RPC an toàn

- RPC từ chối plaintext trừ khi `AURELIA_RPC_ALLOW_PLAIN=1` (chỉ dev cục bộ).
- Production: cấp cert CA thật qua `AURELIA_RPC_TLS_CERT`/`_KEY`; đặt
  `AURELIA_RPC_TOKEN` dài ngẫu nhiên; giới hạn dòng chảy bằng firewall/reverse
  proxy. Có rate-limit và cấm IP tạm thời tích hợp sẵn, nhưng đó không thay
  thế việc đặt sau TLS kết thúc ở lớp biên.

## 6. Sao lưu và khôi phục

1. Dừng node sạch (SIGINT) — không chép LevelDB khi đang chạy mà không có
   filesystem snapshot.
2. Sao lưu cả thư mục storage **và** các file cạnh nó: `<storage>.peers`,
   `<storage>.mmr`, `<storage>.smt`, `<storage>.snapshot`, identity file
   cùng `.trust`. Mất `.mmr`/`.smt` không mất chain: node rebuild từ UTXO
   set (spent history rebuild từ canonical chain nếu bodies còn; sau prune
   sâu thì spent chỉ có trong phần đã giữ lại và cờ `spent_complete` nói rõ).
3. Khôi phục = đặt lại các bản sao và chạy cùng network. Node từ chối mở
   DB của mạng khác kèm thông điệp `network mismatch`.

## 7. Tăng trưởng dữ liệu (đo ở 100k UTXO, ngoại suy ghi rõ)

- LevelDB block store: tùy số khối; snapshot tự động mỗi 1000 khối kèm
  prune giữ 1000 khối gần nhất (`AURELIA_PRUNE_KEEP_BLOCKS`, tắt bằng
  `AURELIA_DISABLE_AUTO_PRUNE=1` cho seed/authority).
- File `.mmr`: ~64B/leaf đã append (UTXO + spent). `.smt`: ~96B/leaf.
  Load sau restart tuyến tính theo số leaf (~0,7s/110k leaf cho MMR ở bản
  Debug; bản Release nhanh hơn).

## 8. Nâng cấp và rollback

Theo `doc/OPERATIONS.md`: build release mới, đối chiếu `SHA256SUMS.txt`,
dừng node, sao lưu (mục 6), thay binary, khởi động. Format version mới
hơn sẽ bị từ chối mở bằng binary cũ — rollback cần bản sao lưu trước nâng cấp.

## 9. Xử lý sự cố nhanh

| Triệu chứng | Kiểm tra |
|---|---|
| `network mismatch` khi mở DB | CN đang chọn nhầm `--network` so với DB, hoặc trỏ nhầm thư mục dữ liệu |
| Chậm đồng bộ | `/relaystats` (fallback cao bất thường?), log `sync failed`, thử seed khác |
| Tip lệch giữa các node | So `height`/`tip` qua `/info`; fork sâu hơn snapshot horizon cần resync vào storage tươi từ seed |
| Gửi tx bị chối "invalid recipient address for network" | Địa chỉ thuộc prefix của mạng khác — kiểm tra `wallet info` và `--network` đang dùng |
| RPC 401/429 | Token sai/thiếu, hoặc vượt rate limit (đợi 60s) |

## 10. Trước khi mở cho công khai (chưa thực hiện)

Phê duyệt bảng tham số trong `docs/PUBLIC_TESTNET_PARAMETERS.md`, tạo và
công bố genesis testnet chính thức để cộng đồng tái lập từ source, vận
hành tối thiểu 2 seed độc lập, và diễn tập khôi phục từ snapshot manifest
bằng một node sạch chưa từng thấy chain. Các bước này thuộc quyết định
của chủ sở hữu, không tự thực hiện trong repo.
