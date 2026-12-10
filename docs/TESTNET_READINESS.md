# TESTNET_READINESS.md — Đánh giá rủi ro sau F49 và chuẩn bị Public Testnet

Status: **PREPARATION ONLY.** Chưa có Public Testnet nào được công bố, chưa có
genesis testnet/mainnet chính thức nào được tạo, Mainnet chưa triển khai.
Tài liệu này phân biệt rõ bốn mức: **VERIFIED** (có bằng chứng chạy thật),
**IMPLEMENTED-UNVERIFIED** (code đã có, chưa kiểm chứng ở quy mô/điều kiện thật),
**MISSING** (chưa có), **EXTERNAL** (phụ thuộc hạ tầng/bên thứ ba).

Linux CI: **VERIFIED-Linux** cho build Release (ubuntu-latest, clang), unit test,
integration smoke, reproducible build, ASan/UBSan unit test, libFuzzer 120s
(2.854.506 runs, không crash) và TSan unit test — run
https://github.com/nguyennhuthiet27032007-ctrl/aurelia/actions/runs/48577417755
(xem `docs/TEST_REPORT.md` mục F49). Các hạng mục VERIFIED khác vẫn là
bằng chứng Windows/regtest trừ khi ghi chú riêng.

## 1. Ma trận rủi ro theo lĩnh vực

### Consensus và chống fork/reorg
- VERIFIED: fork-aware sync (F46) và orphan-persist (F47) có regression sống;
  soak v3 3600s tự hội tụ không cần epilogue; integration fork/partition/heal PASS.
- IMPLEMENTED-UNVERIFIED: reorg vượt snapshot horizon (đường báo lỗi resync);
  retarget AUR-DIFF-1 có vector độc lập trong unit test nhưng chưa chạy trên
  mạng có hashrate thật biến động dài hạn.
- Rủi ro chính còn lại: một miner chi phối hashrate testnet có thể reorg sâu
  tùy ý — chấp nhận được ở testnet, phải đo lại trước bất kỳ bước mainnet nào.

### P2P, discovery, Sybil, DoS
- VERIFIED: AUTH2 handshake ML-DSA-65 (tofu/strict), per-IP cap, peer scoring,
  ban có chọn lọc (F44), gossip v3 hai chiều, attack simulation 5/10/25 node PASS.
- IMPLEMENTED-UNVERIFIED: hành vi trước Internet thật (NAT, ISP chặn cổng,
  đối thủ Sybil số lượng lớn, eclipse dài hạn). Peer book hiện chỉ IPv4.
- MISSING: IPv6; DNS seeds; danh sách seed mặc định trong binary; giới hạn
  outbound theo ASN; cơ chế tự bảo vệ khi toàn bộ seed bị thay thế (trust tofu
  lần đầu là điểm yếu bootstrap đã biết, xem doc/NETWORK_SPEC.md).

### AUTH2, ML-DSA-65, identity và trust
- VERIFIED: identity tự cấp, pin tofu/strict, identity deny-list theo pubkey,
  invalid-auth bị từ chối trong attack sim.
- IMPLEMENTED-UNVERIFIED: luân chuyển khóa identity khi bị lộ (quy trình có
  trong OPERATIONS.md nhưng chưa diễn tập), phân phối pin out-of-band ở quy mô nhiều operator.
- MISSING: thông điệp cảnh báo khi pin thay đổi giữa chừng cho người vận hành
  không chuyên (hiện strict mode từ chối im lặng đúng thiết kế, tofu thì chấp nhận).

### Storage, snapshot, pruning, crash recovery
- VERIFIED: LevelDB chainstate; crash campaign tại 8 điểm snapshot/prune +
  3 kịch bản disk-fail mô phỏng + kill-9 — 12/12 PASS (F45); soak kill/restart lặp lại sống.
- PARTIAL: disk exhaustion thật trên đĩa gần cạn chưa kiểm chứng (chỉ mô phỏng
  bằng env/binary fault-inject, T-62).
- MISSING: khung migration dài hạn cho format version tương lai (SECURITY_REVIEW §3.3);
  canonical height index cho fork sâu (append index hiện = chiều cao canonical tuyến tính).

### Wallet và khóa
- VERIFIED: `newenc` Argon2id + XChaCha20-Poly1305, mật khẩu không qua argv,
  backup/restore bằng copy file, transfer ví↔ví chạy thật trong soak (34 lần ở v3).
- MISSING cho public: wallet mặc định `new` vẫn plaintext hex (đã cảnh báo,
  chỉ dành regtest) — testnet phải hướng dẫn mặc định dùng `newenc`;
  chưa có diễn tập backup/restore trên máy sạch bởi operator không chuyên;
  chưa có quy trình khôi phục khi mất file hoàn toàn (không mnemonic — chủ đích hay thiếu sót cần owner chốt).

### RPC và explorer
- VERIFIED: TLS bắt buộc mặc định (plaintext bị từ chối trừ env dev), token auth,
  rate-limit trả 429 (burst 600 request đo thật), explorer block/tx/height.
- IMPLEMENTED-UNVERIFIED: RPC ghi (gửi tx) phơi ra Internet — cần chính sách
  tách RPC đọc/ghi và cert CA thật; hiện cert qua env nên thay khi vận hành, không đổi code.
- MISSING: reverse proxy/allowlist cho RPC công khai; trang trạng thái mạng công khai.

### Seed node, bootstrap, vận hành đa operator
- IMPLEMENTED-UNVERIFIED: `AURELIA_SEED_PEERS` + peer book persist qua sync thành công;
  3-node mesh và 25-node star đã chạy cục bộ.
- MISSING: seed node công khai 24/7 (hạ tầng EXTERNAL), DNS seed, hướng dẫn
  operator cho người ngoài (runbook hiện tại ở doc/OPERATIONS.md là bản draft regtest/testnet),
  quy trình thêm/bớt seed.

### Monitoring, logging, alerting, nâng cấp
- VERIFIED: health/info qua RPC và CLI `stats`/`utxodigest` để đối chiếu đầu chuỗi.
- MISSING: metrics endpoint, log rotation có cấu hình, cảnh báo tự động khi node
  đứng height/divergence, dashboard công khai, quy trình incident có người trực.
- VERIFIED một phần: upgrade/rollback bằng tay theo OPERATIONS.md đã có quy trình;
  ký release bằng GPG là EXTERNAL (chưa cấu hình key) — binary hiện unsigned.

## 2. Chuẩn bị kỹ thuật cho Testnet — cập nhật F50

Đã triển khai cơ chế tách mạng (chi tiết `docs/NETWORK_SEPARATION.md`,
giá trị đề xuất ở `docs/PUBLIC_TESTNET_PARAMETERS.md`): tham số mạng tập
trung trong `ConsensusParams` (magic/prefix/ports/data-dir/genesis theo
mạng), `select_params` từ chối chain_id lạ, `--network`/env chọn mạng,
storage đóng dấu chain_id và từ chối mở nhầm mạng, magic framing riêng,
genesis hash trong hello + AUTH2, prefix địa chỉ riêng cho testnet (đề xuất),
RPC/explorer hiển thị network+genesis, listener dual-stack IPv6.
Testnet genesis (`577c9a2e…` từ tham số đề xuất) **chưa đóng băng** —
mọi giá trị nhận diện testnet vẫn chờ owner phê duyệt.

## 2 (bản cũ). Chuẩn bị kỹ thuật cho Testnet (đề xuất, CHƯA kích hoạt)

Hiện trạng code (đã kiểm chứng bằng đọc source tại F49):
- Chỉ có 2 bộ tham số: mainnet `chain_id=1`, regtest `chain_id=2`
  (`src/consensus/params.cpp`). `select_params()` rơi về **mainnet** cho mọi
  chain_id khác 2 — thêm testnet mà không sửa hàm này sẽ âm thầm dùng tham số mainnet.
- Một network magic duy nhất `0x31525541` ("AUR1") cho mọi mạng
  (`src/net/protocol.h`); tách mạng hiện dựa vào `chain_id` trong hello và tx.
- Địa chỉ dùng chung tiền tố `aur1` cho mọi mạng (`src/wallet/wallet.cpp`) —
  địa chỉ testnet và mainnet không phân biệt được ở tầng định dạng.
- Node `serve` hiện khởi tạo với regtest params trong CLI; chưa có lựa chọn
  mạng qua CLI/env cho binary vận hành testnet.

Việc phải làm trước khi mở Public Testnet (owner phê duyệt từng mục):
1. Thêm bộ tham số testnet riêng (chain_id đề xuất 3) gồm pow_limit/initial/min
   target dễ đào như regtest nhưng khác genesis hash, và sửa `select_params()`
   tường minh cho cả 3 mạng; chặn rơi-thầm về mainnet.
2. Network magic riêng cho testnet + địa chỉ tiền tố riêng (ví dụ họ `aut1...`
   cần owner chốt) để tránh nhầm lẫn tiền testnet/mainnet.
3. Genesis testnet: tạo một lần, công bố hash + cách tái tạo, đóng băng sau đó.
   Không dùng genesis regtest (timestamp/target trùng) cho testnet công khai.
4. Lựa chọn mạng qua CLI/env cho `serve`/miner/RPC + tài liệu operator riêng cho testnet.
5. Seed nodes: tối thiểu 2–3 seed do các nhà khai thác độc lập chạy, DNS hoặc
   danh sách seed công bố kèm fingerprint identity để pin strict.
6. Faucet: ứng dụng RPC giới hạn theo địa chỉ/IP phát test coin từ ví operator
   (test coin vô giá trị; vẫn chống lạm dụng để faucet không cạn).
7. Explorer testnet trỏ vào RPC của seed operator; monitoring tối thiểu:
   2 node độc lập theo dõi height/tip, cảnh báo khi lệch > N khối.
8. Kịch bản diễn tập trước khi mở: partition/heal giữa các seed, kill seed,
   fork do miner, cấp lại identity — có log làm bằng chứng.
9. Tiêu chí mở công khai: CI Linux xanh, diễn tập trên đạt, runbook operator
   được người ngoài chạy thử thành công, kênh báo lỗi bảo mật công bố.
10. Tiêu chí đóng giai đoạn testnet: đạt độ dài chuỗi/đadia chỉ theo owner chốt,
    đã xử lý mọi lỗi nghiêm trọng phát hiện, audit độc lập hoàn tất trước mainnet.

## 3. Điều kiện tiên quyết trước khi Public Testnet được tuyên bố

- [x] Linux CI (build/release/fuzz/TSan) chạy xanh trên GitHub-hosted runner (run 48577417755).
- [ ] Các mục 2.1–2.4 ở trên được owner phê duyệt và triển khai kèm regression test.
- [ ] Seed infrastructure + faucet + monitoring tối thiểu vận hành (EXTERNAL).
- [ ] Independent audit (T-20) — bắt buộc trước mainnet; có thể chạy song song với testnet công khai nếu owner chấp nhận rủi ro test coin vô giá trị.
- [ ] Quy trình ký release (GPG) cấu hình xong (EXTERNAL).


## 4. Cập nhật F49: sửa trực tiếp `select_params()` + touchpoint cho các hạng mục còn thiếu

**DONE — chain_id không hợp lệ bị từ chối, không còn rơi về mainnet.** Trước F49,
`select_params()` trả tham số mainnet cho mọi chain_id khác regtest (kể cả
chain_id testnet tương lai hay số rác từ CLI). Đã sửa: hàm trả
`const ConsensusParams*`, `nullptr` với chain_id lạ; hai caller CLI
(`cmd_info`, `cmd_demo` trong `src/main.cpp`) báo lỗi và thoát 1. Regression:
5 unit check mới (id hợp lệ resolve đúng đối tượng, 0/3/9999 đều `nullptr`) —
tổng **2050 checks / 0 failures**; kiểm chứng CLI thật: `info 3` và `info 9999`
bị từ chối exit 1, `info 1`/`info 2` không đổi (genesis không bị đụng).

**MISSING (thiết kế đã chốt touchpoint, chờ owner chọn giá trị) — magic riêng từng mạng:**
một hằng số `kNetMagic = 0x31525541` trong `src/net/protocol.h`, dùng ở tầng
framing của `src/net/protocol.cpp`. Việc cần làm khi có tham số testnet:
tham số hóa magic theo `ConsensusParams` (truyền magic vào encode/decode),
thêm magic testnet riêng, và test cắt ngang hai mạng khác magic không giải mã được.

**MISSING (thiết kế, chờ owner chọn tiền tố) — tiền tố địa chỉ riêng:**
`"aur1"` hardcode trong `src/wallet/wallet.cpp` (`encode_address`/`decode_address`,
không nhận tham số mạng). Cần: truyền mạng/prefix vào API ví, prefix testnet
riêng, từ chối địa chỉ thuộc mạng khác ở tầng decode (phòng nhầm tiền testnet/mainnet).

**PARTIAL — phân tách cấu hình mạng khi vận hành:** `NodeContext` đã nhận
`ConsensusParams` tiêm từ ngoài (điểm tốt), nhưng các lệnh vận hành trong
`src/main.cpp` (`serve`, `push`, `sync`, miner...) đang hardcode
`regtest_params()`. Cần lựa chọn mạng qua CLI/env *sau khi* bộ tham số testnet
được phê duyệt; không thêm lựa chọn mainnet cho binary vận hành trước khi có audit.

**MISSING — IPv6:** tầng socket trong `src/net/net.cpp` chỉ dùng `AF_INET`
(`sockaddr_in`, `inet_ntop(AF_INET...)`), định dạng seed `host:port` không chứa
được literal IPv6. Thiết kế: chuyển sang `sockaddr_storage`, dual-stack listener,
parse endpoint hỗ trợ `[ipv6]:port`. Operator IPv6-only hiện không kết nối được.

**PARTIAL — seed/bootstrap:** đã có `AURELIA_SEED_PEERS` + peer book persist sau
sync thành công + gossip v3 học thêm peer. Còn thiếu: DNS seed, seed mặc định
cứng trong binary, và mô hình tin cậy cho lần đầu kết nối seed công khai
(tofu lần đầu vẫn là bề mặt tấn công bootstrap đã biết).
