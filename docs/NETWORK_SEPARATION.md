# NETWORK_SEPARATION.md — Kiến trúc tách mạng (F50)

Status: **IMPLEMENTED + VERIFIED (Windows local + Linux CI pending this push).**
Ba mạng — mainnet (chain_id 1), testnet (chain_id 3, tham số PROPOSED),
regtest (chain_id 2) — có danh tính độc lập xuyên suốt các tầng dưới đây.
Không có đường fallback âm thầm nào về mainnet.

## 1. Nguồn tham số duy nhất: `ConsensusParams` (`src/consensus/params.h/.cpp`)

Mỗi mạng là một bộ `ConsensusParams` đóng băng do factory tạo
(`make_mainnet`/`make_testnet`/`make_regtest`), truy xuất qua
`mainnet_params()`/`testnet_params()`/`regtest_params()`, `select_params(chain_id)`
và `params_by_network_name(name)` — cả hai đều trả `nullptr` cho giá trị lạ
(từ chối, không bao giờ rơi về mainnet).

| Trường | Ý nghĩa |
|---|---|
| `chain_id`, `network_name` | định danh mạng (1/mainnet, 3/testnet, 2/regtest) |
| `network_magic` | magic framing P2P riêng từng mạng |
| `address_prefix` | 4 ký tự đầu địa chỉ ví (`aur1`/`aut1` đề xuất) |
| `genesis_timestamp` | timestamp genesis (mainnet/regtest giữ nguyên 1735689600) |
| `pow_limit`/`initial_target`/`min_target` | cấu hình consensus/PoW theo mạng |
| `default_p2p_port`/`default_rpc_port` | cổng mặc định đề xuất; truyền port `0` cho `serve`/`rpc` để dùng |
| `default_data_dir` | tên thư mục dữ liệu mặc định theo mạng (đề xuất; đường dẫn storage vẫn do operator chỉ định + được đóng dấu, xem mục 3) |
| `allow_legacy_signatures`, `is_test_network` | feature flags theo mạng |

Giá trị nhận diện mainnet (`kMainnetMagic = 0x31525541`, prefix `aur1`,
genesis 2025-01-01) không bị thay đổi bởi F50 — genesis mainnet vẫn là
`416a1853…`, regtest vẫn `226f65f5…` (được pin cứng trong unit test).
Giá trị testnet là **PROPOSED** chờ owner phê duyệt
(`docs/PUBLIC_TESTNET_PARAMETERS.md`); không có genesis testnet chính thức
nào được tạo hay đóng băng.

## 2. Lựa chọn mạng khi vận hành

- `aurelia --network <mainnet|testnet|regtest> <command> …` (cũng hỗ trợ `--network=<name>`),
  hoặc env `AURELIA_NETWORK`. Tên lạ bị từ chối trước khi chạm storage/mạng.
- Không chỉ định = **regtest** (giữ nguyên hành vi mọi script cũ; tuyệt đối
  không tự mở mainnet khi thiếu network identifier).
- Mọi lệnh vận hành (`serve/push/fetch/gettx/sync/headers/rpc/mine/wallet…`)
  dùng `active_params()`; `info`/`demo` vẫn nhận chain_id tường minh và
  bị `select_params` từ chối nếu lạ.

## 3. Storage: đóng dấu mạng trong LevelDB

`BlockStorage::open` ghi khóa `meta/chain_id` (= chain_id của node mở) ngay
lần đầu. Mở một DB đã đóng dấu khác mạng bị từ chối với lỗi
`network mismatch: storage at … belongs to chain_id X, this node is chain_id Y`.
DB cũ chưa có dấu (mọi dữ liệu trước F50) được coi là regtest: chỉ node
regtest được nhận nuôi (đóng dấu 2), node mainnet/testnet từ chối khi DB đã
có dữ liệu. Peer book nằm cạnh storage (`<storage>.peers`) nên tách theo
đường dẫn storage + được bảo vệ bởi dấu mạng của chính storage đó.
Ví/identity là file riêng do operator đặt đường dẫn; địa chỉ trong ví mang
prefix của mạng tạo ví (mục 5).

## 4. P2P: ba lớp từ chối peer khác mạng

1. **Framing magic:** `TcpConnection` được gán `network_magic` từ chain_id
   cục bộ trong `perform_hello` trước khi trao đổi byte đầu tiên. Peer khác
   mạng fail giải mã khung (`bad magic (wrong network?)`) — không vào được handshake.
2. **Hello chain_id + genesis hash:** `HelloPayload` mang `genesis_hash`
   (hello version 4; gossip-capable = 5). `perform_hello` từ chối tường minh
   khi chain_id lệch, genesis lệch, hoặc genesis vắng mặt (peer trước F50).
3. **AUTH2 challenge** ký cả hai genesis hash (ngoài chain_id, nonce, tip,
   identity key) nên MITM không sửa được danh tính mạng hai phía mà không
   phá vỡ chữ ký ML-DSA-65.

Gossip/peer discovery chỉ lưu hành qua các kết nối đã qua ba lớp trên;
seed list tách theo tiến trình (env/file theo storage), không có seed
mặc định của mạng này được dùng cho mạng khác.

## 5. Wallet / RPC / Explorer

- **Wallet:** `encode_address`/`decode_address` nhận prefix của mạng;
  ví tạo dưới mạng nào mang prefix mạng đó (`create_wallet_key(alg, prefix)`).
  Gửi tiền (`wallet send`, `txbroadcast`) và RPC decode địa chỉ bằng prefix
  của mạng đang chạy — địa chỉ mạng khác bị từ chối kèm thông điệp nêu rõ
  mạng/prefix mong đợi. File ví round-trip đúng prefix đã lưu.
- **RPC:** `/info` và `/stats` trả thêm `network` và `genesis`;
  `/address/<addr>` chỉ chấp nhận địa chỉ đúng prefix của node.
- **Explorer:** trang chủ hiển thị network, chain_id và genesis hash của
  chính node đó; không có cơ chế trộn dữ liệu giữa các mạng.

## 6. IPv6 / DNS

- Listener chuyển sang dual-stack: socket `AF_INET6` với `IPV6_V6ONLY=0`
  (một cổng nghe cả IPv4 lẫn IPv6), tự rơi xuống IPv4 thuần nếu stack không
  có IPv6. `accept` dùng `sockaddr_storage` và định dạng peer đúng họ địa chỉ.
- Client kết nối bằng `getaddrinfo(AF_UNSPEC)` (đã có từ trước): hostname,
  IPv4, IPv6 đều chạy; seed có thể là DNS name.
- Endpoint trong peer book/seed dùng dạng canonical `[ipv6]:port` cho host
  chứa `:` (`endpoint_key`/`parse_endpoint`); host IPv6 không đặt trong ngoặc bị từ chối parse.
- DNS seed công khai: chỉ là khả năng phân giải hostname ở trên; chưa có
  domain/DNS seed vận hành nào được đưa vào (cần hạ tầng được phê duyệt).

## 7. Kiểm chứng (F50)

Unit (2085→2093 checks): danh tính ba mạng phân biệt nhau; genesis
mainnet/regtest được pin cứng không đổi; `select_params`/tên mạng lạ trả
`nullptr`; framing khác magic không giải mã chéo; hello genesis round-trip
và hello cũ (thiếu genesis) decode về zero để tầng validation từ chối;
địa chỉ khác prefix bị từ chối hai chiều; storage đóng dấu bị từ chối khi
mở bằng mạng khác và mở lại bình thường bằng đúng mạng.
Tích hợp thực tế (Windows, binary debug): sync IPv6 loopback testnet PASS;
client regtest nối server testnet bị từ chối `bad magic (wrong network?)`;
integration smoke PASS. Linux CI: xem `docs/TEST_REPORT.md` mục F50.
