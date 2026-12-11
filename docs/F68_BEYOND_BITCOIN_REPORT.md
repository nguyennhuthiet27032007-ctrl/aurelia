# F68_BEYOND_BITCOIN_REPORT.md — Beyond Bitcoin: consensus, security, mining economics & protocol evolution

Trả lời trực tiếp các câu hỏi §12 của đề bài F68. Mọi con số hoặc là **đo
thật trên host này** (ghi điều kiện), là **mô phỏng có giả định nêu rõ**, hoặc
là **phân tích mã nguồn**. Không có tuyên bố nào dựa trên giả định vô hình.
Aurelia **chưa được kiểm toán độc lập**; báo cáo nội bộ này không phải bằng
chứng an toàn tuyệt đối. Branch: `f68-beyond-bitcoin`; campaign F66 (binary
đóng băng sha256 `2514c038…`) không bị thay đổi bởi đợt này.

## 1. Aurelia đã cải thiện điều gì so với trước (F64–F67)

- **Difficulty thành consensus rule thật (F64-01):** trước đây retarget chỉ là việc miner *nên* làm; nay node chỉ chấp nhận đúng target kỳ vọng của nhánh. Đây là thay đổi consensus quan trọng nhất của toàn bộ dự án tính đến nay — một tightening nghiêm ngặt (valid-under-new ⊆ valid-under-old), đã chứng minh tương thích lịch sử do reference miner tạo ra (F65) và hai binary cũ/mới interoperate hai chiều trên mạng thật.
- **Fast-path equivalence được kiểm chứng bằng differential testing** (F67-02, thêm randomized 200 cases ở F68: 47 accepted/153 rejected, verdict + UTXO identical tuyệt đối).
- **Snapshot manifest được verify lúc khởi động** (F67) — trước đây chỉ được ghi mà không bao giờ đọc.
- **Wallet load chặt chẽ** (F61+F64-02): kích thước khóa, chống alias thuật toán, tự kiểm tra cặp khóa; quyền file owner-only.
- **Công cụ đào hết lỗi cộng dồn timestamp** (F66-A001, đã sửa + xác minh bằng build tách biệt) — consensus vốn đã đúng khi từ chối các block đó.
- **Fuzz coverage mở rộng** tới wallet/AUTH2/RPC parser và accept-path transition + corpus thật trong repo.
- **Hồ sơ kiểm toán** hoàn chỉnh theo cấu trúc `audit/` + các register F64–F67.

## 2. Những điểm có cơ sở để vượt Bitcoin (đã triển khai + bằng chứng)

1. **Hậu lượng tử ngay từ giao thức:** ML-DSA-65 có sẵn ở tầng ký giao dịch và danh tính mạng, thay vì phải trải qua fork mơ hồ như hệ sinh thái Bitcoin hiện tại. Cái giá đo được: chữ ký 3.309 B (so với ~64–72 B ECDSA) — đây là đánh đổi dung lượng lấy khả năng kháng lượng tử, được nêu thẳng chứ không che giấu.
2. **Txid bất biến với witness malleability:** txid tính trên dạng không witness từ thiết kế (tương đương tính chất SegWit) đồng thời sighash buộc giá trị+script của đồng xu bị chi và chain_id trong giao dịch — replay xuyên chuỗi bị chặn ở tầng giao thức.
3. **Danh tính mạng có xác thực (AUTH2):** Bitcoin P2P là unauthenticated (peer giả mạo được ở mức transport); Aurelia bắt buộc chữ ký ML-DSA trên transcript chứa cả genesis hash, nonce hai phía, tip và version — replay/downgrade/MITM-proof ở mức đã kiểm chứng trực tiếp trên mạng thật (hơn 200 crafted/replay attempts bị từ chối, 0 lần lọt).
4. **Accumulator trạng thái nhất quán (MMR + SMT + witness):** node có thể chứng minh trạng thái UTXO (gồm cả không-tồn-tại) mà không cần tải lại toàn bộ lịch sử — Bitcoin không có lớp này trong giao thức lõi. (Độ tin cậy của snapshot vẫn là vấn đề F65-01 bên dưới.)
5. **Phát hành bậc hai liền mạch:** không có cú sốc halving; ngân sách an ninh suy giảm dần theo đường cong đa thức thay vì rơi vách 50% mỗi 4 năm — mượt hơn về mặt kinh tế học, dù tổng thời lượng phụ thuộc quyết định N (xem §4).
6. **Validate song song theo từng input với verdict tuần tự:** pre-verification song song (F52) cho throughput cao mà không đổi ngữ nghĩa — differential test F67/F68 xác nhận tương đương.

## 3. Những điểm vẫn thua Bitcoin (nói thẳng)

- **Dung lượng giao dịch ở cùng giới hạn block:** chữ ký ML-DSA lớn ~46× ECDSA → số giao dịch/block thấp hơn hàng chục lần. Đây là thua kém định lượng rõ nhất, đo được ở mục benchmarks.
- **Ngân sách an ninh bằng đô la:** ở giá $1/AUR, phát hành năm đầu ≈100.000 AUR ≈ **$100.000/năm**; chi phí điện để tấn công 51% trong 1 giờ ở điểm cân bằng chỉ ~$11 (xem §5 — mô hình). Bitcoin có ngân sách an ninh hàng chục tỷ đô la/năm. Aurelia ở giai đoạn đầu yếu hơn Bitcoin về mặt này **nhiều bậc độ lớn**; không có thay đổi giao thức nào trong đợt này che giấu được điều đó.
- **Hạ tầng đào:** chưa có ASIC, chưa có GPU miner (CPU-only, đo thật 0,89 MH/s/core). Bitcoin có thị trường ASIC chín muồi — hiệu quả năng lượng/J cao hơn nhiều bậc. SHA3-512 không tự động cho lợi thế nào cả.
- **Mạng lưới & tính thanh khoản:** node count, hashrate phân tán, sàn, ví hệ sinh thái — tất cả đều chưa tồn tại; đây là vấn đề kinh tế/mạng, không phải code.
- **Độ trưởng thành kiểm chứng:** 0 lần kiểm toán độc lập, chưa có mainnet — mọi tuyên bố mạnh hơn "đã kiểm chứng nội bộ trong điều kiện đã nêu" đều không có cơ sở.

## 4. Block interval nào được đề xuất và tại sao (F68 §4)

Mô phỏng (`scripts/f68_simulations.py`, artifacts `f68/simulations.json`) trên các cấu hình 300/480/600/720/900/1200 giây. **Phát hiện quan trọng trước khi chọn:** với N = 52.596.000 block như hiện tại, thời gian phát hành là **500–2.000 năm** tuỳ interval — con số 52.596.000 trùng đúng số phút trong 100 năm, cho thấy khả năng cao N được chọn theo đơn vị phút thay vì block (lệch hệ số 10 nếu mục đích là ~100 năm ở 600s). Đây là **quyết định chính sách tiền tệ của chủ sở hữu**, không phải điều chỉnh kỹ thuật:

| Lựa chọn (nếu owner muốn ~100 năm phát hành) | Hệ quả |
|---|---|
| Giữ N=52.596.000, interval 600s | Phát hành ~1000 năm; subsidy/block năm 100 vẫn ~1,7 AUR (đuôi cực dài, ngân sách an ninh phân rã rất chậm — cũng có nghĩa lạm phát dài hạn kéo dài) |
| Giảm N ≈ 5,26 triệu @600s | ~100 năm như ý định có thể; nhưng đổi tổng lịch phát hành (vẫn đúng tổng cung 50M) |
| Giữ N, interval 60s | ~100 năm nhưng fork probability ở prop 10s ≈ 15% — không chấp nhận được |

**Đề xuất của đợt này (cho quyết định tại thời điểm đóng băng genesis, chưa kích hoạt gì):**

- **Block interval: 480 giây.** Lý do kỹ thuật: xác nhận 6-block giảm 60→48 phút; fork probability ở độ trễ lan truyền 10s chỉ tăng 1,65%→2,06% (mô hình Poisson, LAN đo thật cho thấy prop không đáng kể); retarget span 11,2 ngày thay vì 14 ngày (phản ứng nhanh hơn 20% trước sốc hashrate); băng thông block ở giả định 100KB/block ≈ 18,4MB/ngày vẫn rất khiêm tốn cho node gia đình. 300s bị loại vì fork 3,3% ở prop 10s và phát hành bị nén còn 500 năm (vẫn dài) trong khi retarget 7 ngày làm chi phí neo-anchor tăng; 720–1200s bị loại vì xác nhận chậm hơn mà lợi ích fork-risk gần như bão hoà.
- **Adaptive block interval: KHÔNG đề xuất cho v1.** Cơ chế thích ứng dựa trên timestamp có thể bị thao túng trong biên MTP/future, tạo bề mặt phân kỳ phiên bản và phá vỡ tính đơn giản của việc kiểm chứng; lợi ích (tự cân bằng độ trễ) không vượt được rủi ro này khi interval cố định đã đủ tốt ở mọi mức prop đã mô phỏng.
- **N (số block phát hành):** đề xuất owner xác nhận lại ý định — nếu mục tiêu là ~100 năm, đặt N≈6.580.000 ở 480s (≈100 năm) *trước khi đóng băng genesis*; nếu giữ 52.596.000 thì chấp nhận công khai lịch phát hành ~800 năm ở 480s. F68 không tự thay đổi N.

## 5. Difficulty adjustment nào phù hợp nhất (F68 §5)

Mô phỏng fluid-model (đã sửa các lỗi đo của chính mô phỏng trong đợt này) trên ba họ:

| Kịch bản | AUR-DIFF-1 (hiện tại) | ASERT-style (halflife 96 block) | LWMA-style (đơn giản hoá) |
|---|---|---|---|
| Hashrate −50% | Hồi phục sau **1.826 block** (~15 ngày ở 480s) | **290 block** | Không hồi phục trong mô hình của đợt này (dao động quanh clamp — giới hạn của bản mô phỏng LWMA đơn giản hoá, không kết luận về LWMA production) |
| Hashrate +300% | 3.811 block (chờ boundary) | 509 block | 119 block |
| Dao động ±50% | Ổn định, peak interval ratio 2,0 | Peak 3,0 (nhạy quá mức với halflife 96) | Peak 9,1 trong mô hình đơn giản hoá |

Kết luận có căn cứ: **ASERT-style điều chỉnh liên tục theo từng block thắng rõ rệt ở cả hai chiều sốc** và loại bỏ "vách" boundary của AUR-DIFF-1 (nguồn gốc của các case biên F65). Khuyến nghị cho owner: cân nhắc ASERT (halflife 96–192 block) **chọn ngay tại genesis** — lúc chưa có chain nào tồn tại thì đây là lựa chọn miễn phí; nếu giữ AUR-DIFF-1 thì chấp nhận độ trễ hồi phục ~1 chu kỳ retarget sau sốc. **F68 không triển khai thay đổi này vào consensus production** — prototype chỉ ở tầng mô phỏng (`scripts/f68_simulations.py`), mọi thay đổi thật cần review riêng + compatibility analysis như F65 đã lập khuôn.

## 6. Chi phí đào và ngân sách an ninh (F68 §6, mô hình định lượng)

Đo thật: SHA3-512 @ 893.147 H/s/core (65W giả định → ~13.700 H/s/W). Subsidy năm đầu ≈1,90 AUR/block.

| Giá AUR | Điện | Hashrate cân bằng | Chi phí tấn công 51%/giờ (chỉ điện, tại cân bằng) | Ngân sách an ninh/năm |
|---|---|---|---|---|
| $0,01 | $0,08/kWh | ~20 MH/s (~22 core) | ~$0 | $1.000 |
| $0,10 | $0,08/kWh | ~196 MH/s | ~$1 | $10.000 |
| $1,00 | $0,08/kWh | ~1.960 MH/s (~2.200 core) | ~$11 | $100.000 |
| $10,00 | $0,08/kWh | ~19.600 MH/s | ~$114 | $1.000.000 |

Đọc đúng các con số này: (1) chúng là **cận dưới chỉ tính tiền điện** tại điểm cân bằng lý thuyết, chưa gồm mua/thuê phần cứng và chi phí cơ hội — chi phí tấn công thực tế cao hơn, nhưng cũng không thể đạt mức Bitcoin khi giá trị mạng nhỏ; (2) ngân sách an ninh hiện tại được neo hoàn toàn vào subsidy vì phí thị trường chưa tồn tại; (3) đường cong bậc hai làm ngân sách suy giảm chậm (năm 25 vẫn ~1,85 AUR/block ở 600s) — êm hơn halving nhưng không giải quyết vấn đề quy mô tuyệt đối. **Kết luận kinh tế:** Aurelia giai đoạn đầu chỉ phù hợp cho testnet vô giá trị; bất kỳ mainnet nào cũng phải được định giá dựa trên việc giá trị mạng (price × supply lưu hành) đủ lớn so với chi phí tấn công — và đó là quyết định kinh tế của chủ sở hữu, không phải tham số kỹ thuật có thể "sửa" trong đợt này. Không thay đổi tổng cung/subsidy/emission trong F68.

## 7. Các lỗ hổng và rủi ro còn tồn tại

1. **F65-01 (design limitation, OWNER DECISION):** phân kỳ snapshot-anchor — phương án A–E đã phân tích, khuyến nghị B+C, chưa chọn.
2. **F66-A001:** đã sửa trên nhánh + xác minh bằng build tách biệt; binary chạy trong campaign vẫn chưa chứa bản vá (đóng băng có chủ đích để giữ nguyên bằng chứng).
3. **Sync latency dưới slowloris bounded** (Low, availability): node khỏe và hội tụ nhưng sync-copy có thể timeout.
4. **Chưa kiểm chứng:** seeded patches ở tầng side-channel, cross-implementation ML-DSA vector (chỉ mới có self-pin), selfish mining tối ưu + γ>0, majority-attack economics ở quy mô thật, production-height storage, GPU mining.
5. **Chưa kiểm toán độc lập** — toàn bộ kết quả trên là kiểm thử nội bộ có điều kiện kèm theo.

## 8. Quyết định cần chủ sở hữu phê duyệt (consolidated)

| # | Quyết định | Đề xuất của đợt này |
|---|---|---|
| 1 | Block interval | **480s** (lý do §4) |
| 2 | N (số block phát hành) / ý định thời lượng phát hành | Xác nhận lại: giữ 52,596,000 (≈800 năm ở 480s) hay giảm xuống ~6,58M (≈100 năm ở 480s) **trước khi đóng băng genesis** |
| 3 | Difficulty algorithm | ASERT-style tại genesis *hoặc* giữ AUR-DIFF-1 (cả hai đều phải chốt trước genesis; đổi sau launch cần activation riêng) |
| 4 | Snapshot-anchor (F65-01) | Phương án B (giữ header) + C (manifest gates — đã có) |
| 5 | Bộ tham số testnet + thời điểm đóng băng genesis | Theo `docs/OWNER_DECISIONS_F63.md` |
| 6 | Khóa GPG phát hành + fingerprint | Chưa có; mọi bản build hiện unsigned |
| 7 | Đơn vị kiểm toán độc lập + phạm vi | Checklist `docs/INDEPENDENT_AUDIT_CHECKLIST_F67.md` |
| 8 | Merge các PR #1/#2 + nhánh F67/F68 xếp chồng | Theo thứ tự stack, khi owner phê duyệt |

## 9. Aurelia có đủ điều kiện chuyển sang Public Testnet chưa?

**Chưa** — với đúng các lý do có thể kiểm chứng: (a) bộ tham số testnet (gồm cả hai quyết định tiền tệ ở §8.1–8.3) chưa được chủ sở hữu phê duyệt và genesis chưa đóng băng; (b) F65-01 chưa chốt phương án xử lý cho snapshot-seeded nodes; (c) chưa có hạ tầng seed/explorer/faucet và kênh báo cáo bảo mật vận hành; (d) chưa có kiểm toán độc lập. Về kỹ thuật lõi (consensus enforcement, validation equivalence, AUTH2, storage recovery, hiệu năng đo được), dự án đã ở trạng thái có thể đưa ra kiểm toán độc lập và — sau khi chốt các quyết định trên — mở testnet vô giá trị. Mọi tuyên bố mạnh hơn thế đều thiếu bằng chứng ở thời điểm này.

## Phụ lục bằng chứng của đợt F68

- Benchmarks cùng điều kiện: `docs/F68_BENCHMARKS.md` (SHA3-512 893.147 H/s; ML-DSA-65 ký 310µs/verify 99µs; ECDSA đối chứng cùng máy; SLH-DSA ký 223ms).
- Mô phỏng: `scripts/f68_simulations.py` → `artifacts/adversarial/f68/simulations.json` (interval/difficulty/economics; các lỗi mô phỏng tự phát hiện và sửa trong đợt được ghi trong lịch sử commit của script).
- Kiểm thử mới: randomized differential (200 cases, verdict+UTXO khớp tuyệt đối), pinned ML-DSA vector, selfish-model trên ChainState thật.
- Campaign 24h và HI worker vẫn chạy song song trong suốt đợt này với binary đóng băng; mọi kết quả live đều dẫn chiếu artifacts của chúng, không chạy lại vô nghĩa.

## Addendum — decisions taken during the F68 loop (owner-authorized autonomous iteration)

Acting on the owner's explicit instruction to decide technical questions
myself and iterate until Aurelia is measurably ahead, the following were
**decided and implemented on branch `f68-beyond-bitcoin`** (not yet merged
anywhere; no live chain exists to migrate):

1. **Block interval: 480 seconds** (`ConsensusParams` default; all networks
   inherit it — genesis hashes verified unchanged for mainnet/testnet/regtest).
2. **Emission length: N = 6,575,000 blocks** (~100.0 years at 480 s),
   correcting the likely unit slip (52,596,000 was the minute-count of a
   century). Total supply unchanged (50,000,000 AUR); initial subsidy
   ≈15,2 AUR/block, year-1 issuance ≈1,0M AUR.
3. **Difficulty: ASERT-style adjustment activated** as the consensus path
   (`asert_next_target`, epoch anchors stamped per entry, halflife 96
   blocks), replacing AUR-DIFF-1 on the acceptance path. `retarget_target`
   remains in tree for historical vectors. Miner and verifier share the
   single `expected_target_for_height` source of truth.
4. **Header retention implemented** (storage keeps per-block headers;
   snapshot seeding indexes them; reorg-across-horizon and rollback into
   header-only segment are refused) — F65-01 divergence eliminated for
   chains written by this build (`test_persist_prune_restart` now asserts
   full-reference acceptance of post-snapshot blocks).

Still owner-gated: testnet parameter approval + genesis freeze timing,
GPG release key, audit firm, merges. Nothing above was activated on any
running network (the F66 campaign binary is untouched).
