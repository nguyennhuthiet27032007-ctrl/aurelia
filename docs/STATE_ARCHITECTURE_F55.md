# STATE_ARCHITECTURE_F55.md — Kiến trúc xác minh trạng thái có thể mở rộng

Status: **Implemented prototypes + informational production wiring.**
Không có cấu trúc nào dưới đây nằm trong consensus path; genesis/PoW/
block format không đổi. Mọi con số ghi rõ đo thật hay ngoại suy.

## 1. Các mô hình đã đối chiếu

| Mô hình | Commitment | Proof | Non-membership | Update | Ghi chú cho Aurelia |
|---|---|---|---|---|---|
| Bitcoin UTXO (không state commitment) | không có (chỉ merkle của tx/block) | không có | không | O(1) | Node phải giữ toàn bộ UTXO set; snapshot của bên thứ ba không tự xác minh được |
| MMR (Aurelia F52–F54) | peaks fold + count | O(log n) hashes, ~17+peaks | **không** | ~2 combine/append | Append-only, rollback bằng checkpoint; spent MMR tách riêng |
| Utreexo (MMR forest + bridge nodes) | tương tự MMR | membership cho UTXO chưa tiêu | qua spent forest | O(log n), witness do bridge duy trì | Mô hình vận hành stateless client đầy đủ nhất trong họ MMR; phức tạp vận hành bridge |
| Sparse Merkle Tree (F55 prototype) | một hash 64B | 256 tầng, nén bitmap còn ~1,1KB ở 30k | **có** (empty leaf) | 256 combine + map ops /update | Đắt hơn MMR ~100× ở update đo được; đổi lại chứng minh được cả vắng mặt |
| Merkle Patricia Trie (Ethereum) | một hash 32B | O(log) nút bị nén (HPF) | có (missing branch) | O(log) nút | Sinh ra cho account-state có thể bị ghi đè; UTXO set là khóa bất biến-thêm/xoá nên SMT đơn giản là đủ |
| Verkle tree | KZG commitment 48B | ~256B-ish, verify bằng pairing | có | vector commitment | Cần trusted setup + giả định pairing mới; không chọn khi chưa có nhu cầu quy mô đó |
| RSA accumulator | 1 phần tử nhóm | hằng số | với universal accumulator | witness update tốn kém, trusted setup | Không chọn: trapdoor/setup trái nguyên tắc không tin bên thứ ba |
| Authenticated dictionary (paper trail) | — | — | — | — | SMT chính là authenticated dictionary thực tế cho khóa 256-bit |

## 2. Thiết kế đã chọn cho Aurelia (hybrid hai lớp)

- **MMR (UTXO + spent)** — lớp append-only rẻ: duy trì tăng dần theo block
  với chi phí ~2 combine/output (đo: 4,8µs/op ở 100k, bản Debug), proof
  membership ~30µs/proof tại n=100k. Là lựa chọn mặc định cho theo dõi trạng thái.
- **Sparse Merkle Tree** — lớp chứng minh hai chiều: cùng một root chứng
  minh được coin tồn tại đúng giá trị (membership) và outpoint vắng mặt
  (non-membership), điều MMR không làm được. Đánh đổi đã đo: insert
  ~602µs/op tại 30k leaf (Debug), proof gen+verify ~132µs, wire trung bình
  ~1,1KB nhờ nén bitmap các sibling rỗng mặc định.
- **Snapshot manifest** — `.snapshot` text có version, network, chain_id,
  height, block_hash, smt_root, mmr_root, counts và checksum SHA3-256.
  Checksum chỉ phát hiện hỏng/sửa dữ liệu; việc xác thực trạng thái đến từ
  việc tính lại hai root từ UTXO set thật và đối chiếu với manifest gắn
  với block hash cụ thể (`verify_snapshot_manifest`). Canonical vẫn do
  consensus quyết định, không do file manifest.

Định nghĩa leaf/root/proof nằm trong header của từng module
(`coins/utxo_accumulator.h`, `coins/sparse_merkle.h`) với domain
separation riêng; witness cũ bị root mới từ chối tự nhiên (proof cũ
không khớp root mới), và `update_witness` cho phép client lăn witness
về phía trước bằng sibling hash mới rồi vẫn phải verify lại với root mới.

## 3. Chi phí và giới hạn quy mô (đo vs ngoại suy)

Đo thật (Windows, bản Debug -O0 cho core lib, cùng máy):
- MMR: append 100k UTXO 482ms; load persistence 110k leaf 729ms (file
  7,04MB = 64B/leaf + peaks, đúng công thức); proof+verify ~30µs/proof.
- SMT: insert 30k leaf 602µs/op; proof gen+verify 132µs/proof, wire ~1,1KB;
  erase+set ~1,15ms/cặp tại 30k.

Ngoại suy (ghi rõ là ngoại suy, chưa đo):
- MMR ở 1M UTXO: append tuyến tính ~5s khởi tạo, RAM ≈ leaves 64MB +
  internal nodes ~2×1000000 mục (~200MB với overhead) — khả thi;
  100M UTXO: RAM hàng chục GB → bắt buộc chuyển sang disk-backed nodes,
  nằm ngoài prototype này.
- SMT ở 1M leaf: số internal node xấp xỉ n×(256−log2 n) mục — bộ nhớ và
  thời gian insert tăng theo n×depth; đường thực dụng là dựng cây từ
  snapshot theo batch (chia để trị trên khóa đã sắp xếp) thay vì insert
  lẻ, hoặc chỉ duy trì SMT cho snapshot commitment tại các mốc height
  thay vì mọi block. Chưa triển khai batch-build; đây là việc tiếp theo
  có cơ sở nhất trong họ SMT.

## 4. Khôi phục sau crash / reorg / snapshot

- MMR + SMT đều rebuild được từ UTXO set chuẩn (đã có differential test);
  persistence là tối ưu khởi động, không phải nguồn sự thật.
- Mất file persistence: MMR rebuild UTXO từ view + spent từ canonical
  chain qua storage bodies (thiếu phần đã prune thì `spent_complete=false`
  nói rõ); SMT rebuild từ view (không có spent tree riêng — spent-state
  của SMT suy ra từ vắng mặt trong UTXO tree tại cùng root).
- Reorg: rollback journal của SMT (theo khóa) và checkpoint của MMR;
  NodeContext khi phát hiện tip lệch dạng thì rebuild cả hai từ UTXO view.
- Snapshot bị sửa: checksum bắt lỗi ngẫu nhiên; sửa cả checksum vẫn bị
  `verify_snapshot_manifest` bắt vì root tính lại từ dữ liệu thật không khớp.

## 5. Mức độ mới (novelty) — tuyên bố thận trọng

Không có thuật toán mới nào được phát minh ở F55. Phần có thể gọi là
cải tiến của Aurelia là **tổ hợp vận hành**: MMR hai lớp (UTXO + spent)
để membership rẻ, SMT để non-membership và snapshot commitment, cùng
manifest gắn block-hash — cả ba cùng duy trì ngoài consensus với kiểm
chứng độc lập bằng UTXO set chuẩn và có cờ trung thực cho lịch sử bị cắt
bởi pruning. Đây là lựa chọn kỹ thuật có đo lường kèm theo, không phải
khẳng định ưu thế học thuật.

## 6. Rủi ro còn lại

- SMT insert/load vẫn tốn ở quy mô lớn (cần batch-build hoặc disk-backed
  nodes trước khi dùng cho hàng triệu UTXO).
- Witness update hiện là cơ chế thủ công (thay sibling theo proof mới);
  chưa có giao thức đồng bộ witness tự động cho stateless client thật.
- Hai accumulator song song duy trì mỗi block làm tăng chi phí xử lý block
  của node đầy đủ (đo ở quy mô testnet/regtest là chấp nhận được; cần đo
  lại ở quy mô lớn trước khi bật mặc định cho mọi node).
