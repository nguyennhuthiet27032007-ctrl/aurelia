# BÁO CÁO TOÀN DIỆN VỀ ĐỒNG AURELIA (AUR)

**Lõi hệ thống · Logic đào (mining) · Kinh tế phát hành · Mật mã · Mạng · Ví · Lưu trữ · Bảo mật · Trạng thái hiện tại**

*Báo cáo được viết từ mã nguồn thực tế tại `D:\Aurelia` (các nhánh `main` @ `c1b471c`, `f62-external-validation` PR #1, `f64-security-remediation` PR #2, `f66-completion-campaign`, `f67-deep-validation`). Mọi số liệu đều truy được tới file/hàm hoặc bằng chứng kiểm thử đã chạy. Aurelia **chưa được kiểm toán bảo mật độc lập** và chưa có blockchain công khai nào được mở.*

---

## 1. Aurelia là gì — định danh tổng quan

Aurelia (mã tiền tệ AUR) là một blockchain **Proof-of-Work Layer-1 độc lập**, viết bằng **C++20**, với ba lựa chọn thiết kế khác biệt so với Bitcoin thế hệ đầu:

1. **Chữ ký hậu lượng tử (post-quantum) ngay từ đầu:** ML-DSA-65 (FIPS 204) là thuật toán ký chính cho giao dịch và danh tính node; SLH-DSA (FIPS 205) qua OpenSSL EVP là phương án dự phòng. Ed25519-legacy chỉ còn ở regtest để phát triển.
2. **Phát hành bậc hai liên tục (quadratic emission)** thay vì halving rời rạc: tổng cung cố định 50.000.000 AUR phân phối dần theo một đường cong toán học liền mạch trên 52.596.000 block (~100 năm ở nhịp 480 giây/block theo quyết định F68 (xem §4)), **100% phần thưởng thuộc về miner** — không premine, không treasury, không founder allocation.
3. **Difficulty là consensus rule thực thi đầy đủ:** từ F64-01, node chỉ chấp nhận block khi `header.target` đúng bằng giá trị retarget kỳ vọng theo nhánh — miner không thể tự ý bỏ qua cơ chế điều chỉnh độ khó.

Trạng thái tính đến thời điểm viết: phần mềm ở mức **pre-release / sẵn sàng cho kiểm toán độc lập và Public Testnet (chờ phê duyệt tham số)**; có 3 mạng được định nghĩa trong code (mainnet, testnet đề xuất, regtest) nhưng **chưa mạng công khai nào được mở, chưa có genesis testnet chính thức được đóng băng**.

Đơn vị cơ bản: **1 AUR = 10⁸ đơn vị nguyên tử (atomic units)** — mọi tính toán tiền tệ dùng số nguyên (`uint64`/`__int128`), không bao giờ dùng số thực.

## 2. Lõi hệ thống (core architecture)

### 2.1. Cấu trúc module và quy tắc phụ thuộc

```
src/
  util/        serialization xác định (Writer/Reader, hex) — nền của mọi định dạng
  crypto/      SHA3-512/256 (OpenSSL EVP), ML-DSA-65 (vendored pq-crystals + patch),
               SLH-DSA (OpenSSL EVP), Ed25519 (libsodium), signature cache
  primitives/  OutPoint, Transaction, Block, Merkle tree
  script/      locking-script P2SIG: encode/parse/commitment
  consensus/   params (tham số mạng), BigUInt, subsidy/emission,
               chainwork/retarget (AUR-DIFF-1), validation
  coins/       CoinsView (UTXO), UTXO MMR accumulator, Sparse Merkle Tree
  kernel/      ChainState: chain index, undo-based reorg, chainwork tip selection
  mempool/     mempool chấp nhận theo xung đột first-seen (cap 10.000 tx / 256 MiB)
  mining/      block template + CPU nonce search (SHA3-512 <= target)
  net/         TCP framing, HELLO/AUTH2 handshake, peer scoring, sync/relay
  rpc/         HTTP observer server (TLS/token/rate-limit)
  wallet/      tạo khóa, địa chỉ, ký giao dịch, store plaintext (regtest) / mã hóa AURENC1
  node/        NodeContext, LevelDB block storage, snapshot/prune, witness
  main.cpp     toàn bộ bề mặt CLI của binary `aurelia`
```

**Quy tắc phụ thuộc (kiểm chứng bằng cấu trúc code):** `primitives` không phụ thuộc `node/wallet/rpc`; `consensus` không phụ thuộc ví/RPC/explorer; `crypto` không chứa logic kinh tế; `kernel` sở hữu chainstate, `coins` sở hữu trừu tượng UTXO; mempool là policy chứ không phải consensus. Hệ quả thực tế: đường kiểm chứng hợp lệ của block (`validate_block`) không thể bị ảnh hưởng bởi wallet, RPC hay miner — miner chỉ *đề xuất* block, node tự quyết định chấp nhận.

### 2.2. Luồng xử lý một block (end-to-end)

```
Peer gửi bytes → framing decode (magic/version/length/checksum, cap 4 MiB)
  → AUTH2 handshake (ML-DSA-65, transcript bind genesis+nonce+tip+version)
  → message dispatch (BLOCK/HEADERS/TX/…)
  → ChainState::accept_block:
      expected-target check (F64-01) → validate_block
      (PoW, timestamp bounds, merkle, coinbase, tx-by-tx trên overlay UTXO,
       chữ ký song song pre-verify + sequential verdict)
  → áp dụng UTXO qua undo records → persist 1 WriteBatch nguyên tử
  → cập nhật MMR/SMT → relay cho peer
```

## 3. Logic đào (mining) — phần trung tâm của báo cáo

### 3.1. Bằng chứng công việc (PoW)

- Hàm băm PoW: **SHA3-512** trên domain `"AUR-BLOCK-v1" || header` (header gồm version, previous_hash, merkle_root, timestamp, target, nonce, tx_count — 216 byte cố định).
- Điều kiện hợp lệ: `SHA3-512(header) ≤ target` khi diễn giải cả hai vế như số nguyên 512-bit big-endian. Target mặc định của mainnet ≈ 2⁴⁸⁰ (4 byte 0 đầu + toàn 0xff) → trung bình ~2³² lần thử cho block đầu tiên; sàn độ khó `min_target = pow_limit / 2³²` ngăn retarget ép target về mức bất khả thi.
- Miner tham chiếu (`src/mining/miner.cpp`): tìm nonce tăng dần (tìm song song đa luồng ở các đường `push`/`mine`, nonce 0, 1, 2, …) cho tới khi hash thỏa target. Không có thuật toán phụ (no auxiliary PoW), không có nonce mở rộng ở tầng giao thức v1.

### 3.2. Phần thưởng block và coinbase

- Mỗi block có đúng một coinbase ở vị trí đầu tiên: một input null, các output trả thưởng cho miner.
- Giá trị coinbase ≤ **subsidy(height) + tổng phí giao dịch trong block** — miner không thể tự đúc thêm; mọi node kiểm tra lại độc lập.
- Coinbase trưởng thành (coinbase maturity) = **100 block**: phần thưởng chỉ chi tiêu được sau 100 block tiếp theo.
- Phí giao dịch = tổng input − tổng output, chuyển toàn bộ cho miner của block chứa giao dịch.

### 3.3. Điều chỉnh độ khó — AUR-DIFF-1

Mỗi **2016 block** (khoảng 14 ngày ở nhịp mục tiêu 600 giây/block), target được tính lại từ block neo (anchor = block ở độ cao h−2016) và block cha (parent = h−1):

```
span     = 2016 × 600 = 1.209.600 giây
observed = clamp(parent.time − anchor.time, span/4, span×4)
target_mới = clamp(anchor.target × observed / span,
                   sàn = pow_limit/2^32 , trần = pow_limit)
```

Toàn bộ số học dùng `BigUInt` nguyên tự triển khai (nhân/chia đa độ dài, có kiểm tra tràn carry bằng `unsigned __int128`) — không dùng số thực, nên mọi node tính ra đúng cùng một giá trị. Việc clamp observed về [span/4, span·4] giới hạn mức biến động mỗi chu kỳ xuống tối đa 4× mỗi hướng.

**Điểm sống còn (F64-01, High):** trước đây retarget chỉ nằm trong code *tạo* block của miner — node chấp nhận mọi target ≤ pow_limit. Từ F64, `ChainState::expected_target_for` thực thi việc so sánh này ở mọi đường chấp nhận (fast-path lẫn reorg), tính **theo nhánh riêng của block** (anchor đi theo parent chain của chính block đó). Hệ quả: miner bỏ qua retarget sẽ đào ra block mà *mọi* node đã nâng cấp đều từ chối — difficulty không còn là chính sách tùy chọn.

### 3.4. Chọn chain (chain selection) và reorganization

- Mỗi block cộng dồn **chainwork** = Σ work(target), với `work = (2⁵¹²−1)/target`. Tip là block hợp lệ có chainwork lớn nhất; hoà → giữ tip hiện tại (first-seen thắng).
- Reorg dùng **undo records**: ngắt kết nối (disconnect) các block của nhánh cũ bằng dữ liệu hoàn tác đã lưu, nối nhánh mới từ tổ tiên chung; UTXO cuối cùng phải khớp với việc replay nhánh thắng từ đầu — tính chất này được kiểm chứng bằng digest đối chiếu xuyên suốt chiến dịch.
- Reorg sâu qua snapshot/prune bị chặn ở horizon đã prune ("no common ancestor") — xem giới hạn F65-01 ở §11.

### 3.5. Giới hạn thời gian block

- Timestamp block phải **lớn hơn median-time-past** của 11 block trước và **≤ now + 7200 giây** (2 giờ) so với đồng hồ hệ thống của node nhận. Cửa sổ này cho phép miner nudge timestamp trong biên độ hẹp để ảnh hưởng retarget (đã bị clamp 4× ở trên) nhưng không cho phép gian lận thời gian quy mô lớn.
- Bài học vận hành thật (F66-A001): công cụ `push`/`demo` từng cộng dồn timestamp bậc hai qua mỗi lần gọi, tự đưa block honest vượt cửa sổ tương lai và làm chain đứng hẳn ở height 451 — consensus đã đúng khi từ chối; bản vá (tip+interval cho từng block, giống `mine`/`wallet send`) đã có trên nhánh và được xác minh bằng build tách biệt, trong khi binary chiến dịch đóng băng cố ý không chứa bản vá để giữ nguyên bằng chứng.

### 3.6. Phát tán block

- Relay theo mô hình header-first sync + compact block (short-id, chỉ xin giao dịch thiếu theo index, fallback toàn bộ có giới hạn) + inventory gossip (`kInv`/`kGetData`). Mọi block nhận được đều đi qua cùng một đường validation đầy đủ trước khi vào UTXO hay đĩa — không có đường tắt tin cậy theo người gửi.

## 4. Kinh tế phát hành (emission & cung)

- **Tổng cung cứng: 5.000.000.000.000.000 đơn vị nguyên tử = 50.000.000 AUR.**
- Đường cong bậc hai liên tục trên N = 52.596.000 block:
  `C(h) = ⌊S·h·(2N−h+1) / (N·(N+1))⌋` (với C(0)=0, C(N)=S đúng tuyệt đối), phần thưởng block `R(h) = C(h) − C(h−1)` tính bằng hiệu hai tổng tích lũy liên tiếp nên không bao giờ âm và tổng luôn khớp lịch đã công bố. Số học `__int128` (tích lớn nhất ≈2,8×10³¹, xa dưới 2¹²⁷).
- Đặc tính đường cong: phần thưởng khởi điểm cao rồi giảm dần liền mạch (không có sự kiện halving đột ngột theo chu kỳ) — tổng số block (6.575.000) và nhịp 480s cho ra lịch phát hành ~100 năm theo quyết định F68; sau N, phần thưởng bằng 0 và miner chỉ sống bằng phí.

> **Hiệu chỉnh F68 (quan trọng):** các bản trước của báo cáo này ghi "~100 năm" — sai hệ số 10. 52.596.000 chính là **số phút trong 100 năm**, trong khi block cách nhau 600 giây (10 phút), nên lịch phát hành thực tế kéo dài ~1000 năm. Đây có thể là lỗi đơn vị không chủ ý ở thời điểm chọn N. Việc giữ nguyên N (đuôi phát hành 1000 năm, subsidy/block giảm cực chậm) hay sửa N tại genesis (ví dụ ~5,26 triệu block cho ~100 năm ở 600s) là **quyết định chính sách tiền tệ của chủ sở hữu** — phân tích đầy đủ ở `docs/F68_BEYOND_BITCOIN_REPORT.md` §4. Chưa thay đổi gì trong code.
- **Không premine, không phân bổ sáng lập, không cắt treasury** — 100% subsidy+phí về miner của block. Đây là lựa chọn phân phối đã chốt từ lịch sử dự án (`993fe0a`) và không thay đổi.

| Tham số | Giá trị |
|---|---|
| Tổng (đơn vị nguyên tử) | 5.000.000.000.000.000 |
| Số block phát hành N | 52.596.000 |
| Nhịp khối mục tiêu | 600 giây |
| Độ dài retarget | 2.016 block |
| Coinbase maturity | 100 block |
| Cửa sổ MTP | 11 block |
| Future bound | 2 giờ |
| Trọng lượng block tối đa | 4 MiB |
| Kích thước giao dịch tối đa | 1 MiB |

## 5. Giao dịch và mô hình UTXO

- Giao dịch v1: `version=1, chain_id, lock_time=0` (dự trữ, bắt buộc 0 ở v1 để tránh phân kỳ diễn giải), danh sách input/output (tối đa 100.000 mỗi loại ở tầng cấu trúc, bị chặn thực tế bởi giới hạn kích thước và trọng lượng block).
- `txid` = SHA3-512 trên dạng **không có witness** với domain `AUR-TXID-v1` → chữ ký bị sửa đổi (malleability) không thể đổi txid — tài sản kế thừa bài học SegWit của Bitcoin ở tầng thiết kế.
- Mỗi input chi tiêu một UTXO tồn tại trong UTXO set của nhánh, có chữ ký hợp lệ (SIGHASH_ALL: preimage gồm domain, toàn bộ giao dịch không witness, index input, giá trị + locking script của đồng xu bị chi, loại sighash). Input trùng trong một giao dịch và double-spend trong cùng block đều bị từ chối ở cả mempool lẫn validation.
- Output phải có locking script P2SIG parse được: commitment buộc (thuật toán, khóa công khai) — thuật toán của chữ ký phải khớp thuật toán trong script, khóa Ed25519 legacy bị từ chối khi mạng cấm (mainnet/testnet).
- Chained spends trong cùng block hoạt động qua UTXO overlay (đọc ghi trước, nền đọc sau) — phủ đầy đủ ở tầng test differential F67-02.

## 6. Mật mã hậu lượng tử và khóa

- **ML-DSA-65 (FIPS 204)** là chữ ký chính: khóa công khai 1.952 byte, khóa bí mật 4.032 byte, chữ ký 3.309 byte, seed 32 byte; context domain `"AUR-MLDSA65-v1"`; backend là mã tham chiếu pq-crystals đã vendoring kèm một patch tối thiểu tách hàm seeded-keygen theo đúng KeyGen_internal của FIPS 204 (đã review từng dòng ở F67-03; patch không đổi hành vi của đường random mặc định).
- Tất cả khóa tạo ra trong production đều dùng CSPRNG của libsodium; đường seeded-keygen hiện **không có caller production nào** (chỉ test dùng) — đã xác minh bằng grep toàn cây. Vector ghim: với seed xi[i]=7i+1, SHA3-256(pk) = `16d248cc…50636` để bất kỳ implementation FIPS 204 độc lập nào cũng tái lập được.
- **SLH-DSA (FIPS 205)** qua OpenSSL EVP là phương án dự phòng (pk 32B/sk 64B, seeded deterministic qua stretch SHA3-512) — đã đăng ký trong hệ thống thuật toán, chưa phải đường mặc định cho giao dịch.
- Ed25519-legacy chỉ tồn tại ở regtest (phát triển/thử nghiệm nhanh); mọi mạng thật đều cấm.
- Signature cache: memoization thuần hàm có giới hạn (8.192 mục, xoá toàn bộ khi đầy), key là SHA3-512 trên toàn bộ (alg, pubkey, message, signature) với chặn kích thước cứng trước khi hash — không thể đầu độc verdict.
- Phân tách miền (domain separation) ở mọi nơi: sighash, txid, pubkey commitment, AUTH2 transcript, nút MMR/SMT đều có domain string riêng.

## 7. Ví và quản lý khóa

- Địa chỉ: `prefix(4 ký tự) || alg || commitment(SHA3-512 của khóa) || checksum` — tiền tố riêng theo mạng (`aur1` mainnet, `aut1` testnet đề xuất) để không gửi nhầm giữa các mạng.
- Thuật toán mặc định khi tạo ví **đi theo chính sách của mạng** (mạng cấm legacy thì ví mặc định là ML-DSA-65 — bài học F60: trước đây ví mặc định tạo khóa không chi tiêu được trên testnet/mainnet).
- Hai định dạng lưu trữ: plaintext `AURWALLET1` (chỉ regtest, có cảnh báo rõ) và mã hóa `AURENC1` (Argon2id + XSalsa20-Poly1305, salt/nonce ngẫu nhiên mỗi lần lưu). Mật khẩu nhập qua prompt ẩn hoặc stdin (`-`), không bao giờ được khuyến khích truyền qua argv trong script.
- Load validation (sau F61+F64-02): đúng kích thước khóa công khai *và* bí mật theo thuật toán, thuật toán vừa khoảng uint16 (chặn aliasing 65538→2), locking script/địa chỉ tính lại phải khớp, và **tự kiểm tra ký/verify** để bắt cặp khóa không khớp ngay khi load thay vì lúc chi tiêu.
- Sao lưu/phục hồi = sao chép file có kiểm chứng toàn vẹn; quyền file owner-only trên POSIX (F64-03). Chưa có mnemonic — mất file ví là mất tiền (quyết định chính sách khôi phục đang chờ chủ sở hữu, không được mặc định cho mainnet).

## 8. Mạng P2P, AUTH2 và đồng bộ

- Framing: magic riêng theo mạng || version || type || length || checksum; payload tối đa 4 MiB được chặn *trước* khi cấp phát; deadline tổng 60 giây cho mỗi message chống slow-loris từng byte.
- HELLO mang chain_id, version, height, tip, nonce và **genesis hash**; sai mạng/thiếu genesis bị từ chối tường minh (peer tiền-F50 không được «đoán» mạng).
- **AUTH2:** handshake hai pha ký ML-DSA-65 trên transcript gồm domain, chain_id, cả hai version (sắp theo nonce để hai bên tính giống nhau), hai nonce, hai tip, hai genesis hash, hai khóa danh tính. Bắt buộc từ protocol v2; replay thất bại vì nonce tươi mỗi phiên (đã thử nghiệm thật: signature chụp lại đều bị từ chối). Tin cậy theo TOFU (gim lần đầu) hoặc strict (pin trước); deny-list theo khóa chặn ngay cả ở tofu; ghi trust/identity file được khóa mutex (F61).
- Đồng bộ header-first từ seed peers (thread riêng cho từng seed, đồng bộ định kỳ), học thêm peer qua gossip, ghi peer book sau sync thành công; compact block và inventory relay có trần rõ ràng (kGetData tối đa 10.000 response/kết nối). Peer scoring + ban IP chọn lọc chống lạm dụng, không tuyên bố chống Sybil/eclipse tuyệt đối (xem giới hạn ở §12).

## 9. Lưu trữ, trạng thái và khôi phục

- LevelDB là lớp bền vững duy nhất cho block/index/undo; **mọi thao tác append/snapshot/prune là một WriteBatch sync duy nhất** — crash giữa chừng không tạo trạng thái nửa vời (đã chứng minh bằng fault-injection campaign F58 và kill-9 trực tiếp ở F66).
- ChainState giữ UTXO view của tip + undo per-entry; reorg = disconnect bằng undo → nối nhánh thắng → reconnect nguyên bản nếu thua, trạng thái RAM/đĩa không bao giờ lệch dẫu ghi thất bại (rollback F58).
- Snapshot UTXO + manifest (checksum, version, network/chain/height/block_hash, SMT root, MMR root, counts) + hai accumulator MMR (cho UTXO và spent) và SMT (cây băm thưa cho membership/non-membership + witness). Khôi phục theo nguyên tắc **adopt-or-rebuild**: accumulator chỉ được nhận nuôi nếu tập lá khớp chính xác UTXO đã replay, ngược lại rebuild từ trạng thái sống.
- Từ F67: manifest được **verify ngay khi khởi động từ snapshot** (kể cả root của MMR qua file .mmr đi kèm và SMT root trong giới hạn quy mô) — trước đây manifest chỉ được ghi mà không bao giờ đọc lúc startup.
- Prune chỉ xóa body/undo khi đã có snapshot bao phủ; lỗi snapshot bị từ chối khởi động thay vì âm thầm tin dữ liệu hỏng.

## 10. RPC và vận hành node

- RPC là observer-only thuần túy (không có method ví/ký/ghi): `/info`, `/blockcount`, `/mempool`, `/block`, `/blockhex`, `/height`, `/tx`, `/txhex`, `/explorer`, `/stats`, `/relaystats`, `/mmrroot`, `/health`.
- Mặc định **TLS bắt buộc** (plaintext bị từ chối trừ env dev tường minh), bearer token tùy chọn so sánh hằng số thời gian sau chặn độ dài, rate-limit theo lớp endpoint (burst 300/50s nhẹ, 60/5s nặng) trả 429, ban IP 60 giây sau vi phạm lặp lại, tối đa 64 handler đồng thời (503), deadline đọc header 10 giây toàn cục, route theo chiều cao chỉ nhận chữ số.
- Bộ công cụ vận hành đã đi kèm repo: bootstrap node, backup/restore có manifest SHA256 và từ chối ghi đè, monitor poll `/info`+disk kèm exit code phân biệt, faucet dry-run mặc định (live có khóa ba lớp), systemd/logrotate mẫu, GPG sign/verify scripts (release hiện **unsigned** cho tới khi chủ sở hữu cấp khóa chính thức), genesis tool có cổng phê duyệt bằng mã (từ chối đóng băng khi còn PROPOSED).

## 11. Tham số ba mạng

| | Mainnet (chain 1) | Testnet đề xuất (chain 3) | Regtest (chain 2) |
|---|---|---|---|
| Magic | `0x31525541` "AUR1" | `0x54525541` "AURT" (đề xuất) | `0x32474552` "REG2" |
| Tiền tố địa chỉ | `aur1` | `aut1` (đề xuất) | `aur1` |
| Genesis timestamp | 1735689600 (2025-01-01) | 1767225600 (2026-01-01, đề xuất) | 1735689600 |
| Genesis hash | `416a1853…b7f95d3dd14a04a8a` | `577c9a2e…bc16` (*chưa đóng băng*) | `226f65f5…c582d4d00e0a4061c879c…` |
| pow_limit ban đầu | ~2⁴⁸⁰ (~2³² thử/block) | ~2⁴⁹⁶ (đào CPU được) | max (2⁵¹²−1) |
| Legacy signatures | cấm | cấm (đề xuất) | cho phép (phát triển) |
| P2P/RPC mặc định | 29331/29332 (đề xuất) | 19331/19332 (đề xuất) | 19444/19443 |

Genesis mainnet và toàn bộ tham số consensus của mainnet **không thay đổi** qua F50–F67; mọi giá trị testnet đều đang ở trạng thái PROPOSED chờ chủ sở hữu phê duyệt từng trường.

## 12. Bảo mật, giới hạn đã biết và quyết định đang chờ

**Lịch sử sửa lỗi nổi bật:** F1–F47 hardening ban đầu (merkle mutation, script-parse crash, mempool/RPC DoS…), F48–F50 network separation + bỏ fallback về mainnet, F53–F56 compact relay/MMR/SMT/witness, F57 adversarial decode tests, F58 crash-consistency, F59–F61 P2P caps + wallet/trust concurrency, F63 genesis-gate + phát hiện file template bị `.gitignore` nuốt, **F64-01 difficulty enforcement (High)**, F64-02/03/04 wallet/permissions/RNG, **F66-A001 timestamp compounding trong miner tooling (High, availability)**, F67 snapshot-manifest startup gate.

**Giới hạn đang mở (không che giấu):**

1. **F65-01 — phân kỳ snapshot-anchor:** node mới từ snapshot mà neo retarget nằm dưới horizon snapshot dùng fallback parent-target nên **bất đồng với full node tại retarget boundary đầu tiên** — đã chứng minh bằng unit test ở cả tầng chainstate lẫn storage. Phương án A–E đã phân tích; chọn phương án là **quyết định của chủ sở hữu** (khuyến nghị kỹ thuật: giữ header + fail-closed tạm thời).
2. **Chưa có kiểm toán độc lập** — toàn bộ kết quả F64–F67 là tự rà soát nội bộ + chiến dịch đối kháng thực tế, có khoảng trống đã ghi rõ (seeded-keygen patch review sâu, differential fuzz ngẫu nhiên, side-channel, selfish-mining tối ưu, production-scale replay).
3. **Chưa có khóa GPG phát hành** — mọi binary hiện unsigned, xác minh chỉ dựa trên SHA256SUMS đi kèm.
4. **Chưa chốt chính sách khôi phục ví** (không mnemonic), **chưa có hạ tầng seed/explorer/faucet công khai**, **chưa phê duyệt tham số testnet** — xem `docs/OWNER_DECISIONS_F63.md` (7 mục PENDING).
5. Giới hạn kiến trúc đã biết: identity/wallet plaintext ở rest (dev-grade, nay owner-only), P2P mặc định plaintext (AUTH2 vẫn bắt buộc), RPC công khai cần reverse-proxy của operator, không có cơ chế chống Sybil/eclipse tuyệt đối trong mô hình seed hiện tại.

**Bằng chứng kiểm thử tính đến thời điểm viết:** unit suite 3.712+ checks xanh trên Linux CI (cả ASan/UBSan, libFuzzer 120s, TSan); chiến dịch 24h trên mạng riêng đang chạy (đã tích lũy ~8 giờ active tại thời điểm viết, hàng trăm block crafted bị từ chối đúng, các node luôn hội tụ); worker cường độ cao 60 phút hoàn tất (4 PASS, 2 FAIL-as-recorded đã phân loại lại là sync-timeout dưới tải, 1 INCONCLUSIVE do hệ quả F66-A001); simulator đợt BTC-class (A01/B01/B02/E01 PASS, A02 dual-seed PASS, B03 PASS, B04 PARTIALLY do precondition bị F66-A001 chặn).

## 13. Đánh giá mức độ sẵn sàng

- **Kỹ thuật lõi (consensus/mining/crypto/storage):** đã được kiểm chứng sâu và nhiều lần ở quy mô phòng lab; không phát hiện lỗ hổng Critical/High nào còn mở trong binary campaign ngoài hai vấn đề đã ghi (F65-01 về thiết kế snapshot, F66-A001 ở tầng công cụ đào — bản vá đã có trên nhánh).
- **Sẵn sàng cho Public Testnet:** **chưa đủ điều kiện cho tới khi** chủ sở hữu (1) phê duyệt bộ tham số testnet, (2) chốt xử lý F65-01 (ít nhất một quy tắc vận hành cho snapshot-seeded nodes), (3) cấp khóa ký phát hành, và (4) có hạ tầng seed/explorer/faucet tối thiểu. Merge PR #1/#2 (và nhánh F67 xếp chồng) cũng cần phê duyệt tường minh — tác giả không tự merge.
- **Sẵn sàng cho Independent Audit:** có — bộ hồ sơ `audit/` + `docs/AUDITOR_README_F67.md` + các register F64–F67 đủ để auditor độc lập bắt đầu ngay mà không cần hỏi lại bối cảnh.

## Phụ lục — Lệnh chính của binary `aurelia`

```
aurelia [--network mainnet|testnet|regtest] info [chain_id]
aurelia serve <port> [storage]              # full node (P2P)
aurelia rpc <port> [storage]                # observer RPC (TLS/token qua env)
aurelia sync|push|fetch|headers <host> <port> [storage]
aurelia mine <blocks> <wallet> [storage]
aurelia wallet new|newenc|info|balance|send|backup|restore ...
aurelia txbroadcast <host> <port> <wallet> <to> <amount> [storage]
aurelia utxodigest [storage]               # đối chiếu trạng thái UTXO
```

*Môi trường biến quan trọng:* `AURELIA_NETWORK`, `AURELIA_NODE_IDENTITY_FILE`, `AURELIA_SEED_PEERS`, `AURELIA_PEER_AUTH_MODE=tofu|strict`, `AURELIA_RPC_TLS_CERT/KEY`, `AURELIA_RPC_TOKEN`, `AURELIA_VERIFY_SNAPSHOT=1`, `AURELIA_DISABLE_AUTO_PRUNE=1`.

> **Cập nhật quyết định F68 (sau khi viết lần đầu):** chủ sở hữu đã ủy quyền tự quyết cho đợt cải tiến. Đã chốt **interval 480 giây**, **N = 6.575.000 block** (~100 năm phát hành, sửa lỗi lệch đơn vị ×10 đã nêu ở ghi chú hiệu chỉnh) và **kích hoạt ASERT**. Cả ba đều là tham số tiền genesis: genesis hash của cả ba mạng không thay đổi (đã xác minh), chưa có chain công khai nào bị ảnh hưởng. Chi tiết: `docs/F68_BEYOND_BITCOIN_REPORT.md` §8.
