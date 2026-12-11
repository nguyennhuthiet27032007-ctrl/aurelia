# TEST_REPORT.md — Báo cáo kiểm thử Aurelia

Chỉ ghi kết quả đã thực sự chạy. Không đánh dấu DONE khi chưa có bằng chứng.

## Lần chạy gần nhất (đợt F20–F21)

| Hạng mục | Kết quả | Ghi chú |
|---|---|---|
| Build `cmake --build --preset debug` | PASS (exit 0) | Toolchain: clang++ llvm-mingw + ninja + cmake qua PATH cục bộ; TMPDIR đặt trên D: do ổ C: đầy |
| Unit test `build/cmake-debug/test/aurelia_test.exe` (chạy từ thư mục gốc repo) | **checks=1657 failures=0, ALL TESTS PASS** | Cần `libsodium.dll` cạnh test exe (đã copy). Chạy qua ctest fail CWD với path tương đối `build/...` trong test — chạy trực tiếp từ repo root |
| RPC smoke: không đặt `AURELIA_RPC_TOKEN` | HTTP 200 | Hành vi legacy cho regtest cục bộ |
| RPC smoke: đặt token, không gửi header | HTTP 401 | `{"error":"unauthorized"}` |
| RPC smoke: đặt token, token sai | HTTP 401 | |
| RPC smoke: đặt token, đúng `Bearer secret123` | HTTP 200 | |
| RPC rate-limit smoke: 600 request song song vào `/info` | **395×200, 205×429 trong 14s** | Khớp burst 120 + refill 20/s; peer bucket dùng chung khi không có IP (fallback) |
| DB versioning | Covered gián tiếp | Unit test storage mở lại DB đã có version=1 (reopen paths); legacy-DB upgrade chỉ kiểm chứng qua code path, chưa có test fixture DB cũ riêng |

## Kết quả đã ghi nhận trước đó (không chạy lại trong lần này)

- Fuzz deserialize smoke 200.000 vòng: **chạy lại ở đợt F28/F29 — PASS**
  (`fuzz iterations=200000 done`, exit 0; compile với `TMPDIR` trên D: vì ổ
  C: đã đầy, link trực tiếp với `libaurelia_core.a` hiện tại). Coverage-guided
  fuzzing (libFuzzer/AFL) vẫn chưa chạy — xem mục còn thiếu.
- ASan/UBSan run (preset `windows-clang-sanitize`, chạy lại ở đợt hiện tại):
  **1676 checks / 0 failures, exit 0** — không có báo cáo sanitizer
  (chạy với `ASAN_OPTIONS=detect_leaks=0` vì leak checker của MinGW ASan
  không đáng tin cậy trên Windows; memory errors/UB đều được kiểm tra).

## Chưa kiểm thử / còn thiếu

- Storage crash thật (kill -9 giữa chừng append) — hiện chỉ kiểm chứng reopen.
- P2P đa tiến trình, partition/eclipse, malicious-peer scenario tests.
- TSan cho phần mạng/mining threads.
- RPC TLS (chưa triển khai) nên chưa có kiểm thử TLS.
- Independent audit (ngoài phạm vi tự kiểm thử).

## Lần chạy kiểm chứng T18 (TLS + auth + rate-limit/ban)

| Hạng mục | Kết quả | Ghi chú |
|---|---|---|
| Build `cmake --build --preset debug` | PASS (exit 0) | |
| Unit test (gồm `test_rpc_plain_refused`) | **checks=1676 failures=0** | Từ chối plaintext khi không có cert và không có `AURELIA_RPC_ALLOW_PLAIN=1` |
| TLS + token: không gửi Authorization | HTTP 401 | Server dùng self-signed cert sinh bằng openssl, `CN=localhost` |
| TLS + token đúng | HTTP 200 | |
| Plain HTTP probe vào cổng TLS | Kết nối bị drop (curl 000), server vẫn sống | Handshake fail chỉ drop kết nối đó, request HTTPS ngay sau vẫn 200 |
| Burst 300 request song song vào `/tx/<64 số 0>` (heavy) | **71×404 + 229×429** | Bucket heavy burst 60/refill 5/s |
| Request `/info` ngay sau burst | `{"error":"ip temporarily banned"}` | ≥50 vi phạm trong cửa sổ kích hoạt ban 60s ở tầng IP |
| RPC không có cert, không ALLOW_PLAIN (smoke ngoài unit test) | Server thoát với lỗi "refusing plaintext RPC" | Đã thấy trong log smoke lần đầu cert chưa sinh |

## Lần chạy kiểm chứng F27 (peer book + periodic seed sync, testnet cục bộ 3 node)

| Hạng mục | Kết quả | Ghi chú |
|---|---|---|
| Build + unit test | PASS, **1676 checks / 0 failures** | |
| Node A serve (18571), node B serve (18572) với `AURELIA_SEED_PEERS=127.0.0.1:18571` | Khởi động OK | B sync ngay lúc start (height 0) |
| Push 5 block vào A | PASS | Pusher đào trên chain riêng rồi gửi sang A |
| Đợi 18s (B re-sync định kỳ 15s) rồi `sync` từ B vào storage tươi | **height=5, exit 0** | B đã tự hội tụ mà không cần lệnh sync thủ công thêm |
| Peer book của B (`.tmp/tnB.peers`) | Chứa `127.0.0.1:18571` | Seed sync thành công được persist cho lần restart sau |

## Lần chạy kiểm chứng F28/F29 (tx index + graceful shutdown + fuzz)

| Hạng mục | Kết quả | Ghi chú |
|---|---|---|
| Build `cmake --build --preset debug` | PASS (exit 0) | |
| Unit test | **checks=1679 failures=0** | Gồm test `find_transaction` qua tx index (height=1, txid khớp) |
| Fuzz deserialize standalone 200.000 vòng | **PASS** (`fuzz iterations=200000 done`, exit 0) | Compile lại từ `libaurelia_core.a` hiện tại; cần `TMPDIR` trên D: |

## Lần chạy kiểm chứng F35/F36 (P2P TLS + downgrade binding + snapshot v2)

| Hạng mục | Kết quả | Ghi chú |
|---|---|---|
| Build + unit test (chạy 2 lần liên tiếp) | **1703 checks / 0 failures ×2** | Lần đầu sau retry-fix vẫn dính flake file-lock ở trust test một lần; thêm retry khi mở append giúp hai lần chạy liên tiếp đều xanh |
| Mesh TLS 3 node (A serve TLS, B serve TLS + seed A bằng pin, push bằng pin, C sync bằng pin từ B) | **height=5, exit 0** | AUTH2 chạy bên trong TLS ở mọi chặng |
| Pin sai (64 số 0) | **Exit 1**: `tls: server certificate pin mismatch` | Từ chối đúng thiết kế |
| Plain HTTP probe vào cổng P2P TLS | Kết nối bị drop, server vẫn sống | Handshake fail chỉ drop kết nối đó |
| Snapshot bench: 20.000 UTXO tổng hợp | stored 6.294B vs thô 22.249B (**ratio 0.283**), load ~1.48ms | Dữ liệu tổng hợp (script lặp) — ratio lạc quan hơn UTXO thật |

## Lần chạy kiểm chứng F37 (TLS autoprovision + pin-TOFU + canonical index + snapshot v2)

| Hạng mục | Kết quả | Ghi chú |
|---|---|---|
| Build + unit test (chạy 2 lần liên tiếp) | **1717 checks / 0 failures ×2** | Gồm canonical height lookup + prune không đọc được body đã prune + snapshot tamper bị checksum từ chối; trust append thêm retry chống file-lock Windows |
| Serve A với `AURELIA_P2P_TLS_AUTOPROVISION=1` (chưa có cert) | Log `P2P TLS: self-signed certificate provisioned (regtest/dev)` + `P2P transport: TLS enabled` | Tự sinh cert/key tại đường dẫn cấu hình |
| B serve seed=A với `AURELIA_P2P_TLS_PIN_FILE` (chưa biết pin) | Dial TLS thành công, học pin vào file | Pin file chứa `127.0.0.1 a99fe0ae…` |
| Push 5 block bằng pin-file client, B re-sync định kỳ qua TLS | Hội tụ height=5 | AUTH2 chạy bên trong TLS mọi chặng |
| Sync từ B (plain) và từ A (pin file) vào storage tươi | **Cùng height=5, cùng tip** | `syncB_exit=0`, `syncA_exit=0` |
| Snapshot bench với locking script thực tế hơn (commitment bán ngẫu nhiên) | stored 7.073B vs thô 22.249B (**ratio 0.318**), load ~1.53ms | SK LZSS tự chứa, không còn phụ thuộc zlib ngoài |
| Python consensus vectors (mô phỏng hashrate shock/timestamp) | **PASS** | Kèm ở `test/consensus_vectors.py` |

## Lần chạy kiểm chứng F43 (discovery loop, snapshot verify, attack 25 node)

| Hạng mục | Kết quả | Ghi chú |
|---|---|---|
| Build + unit test (chạy 2 lần liên tiếp ở các đợt trước đều xanh sau retry-fix) | **2006 checks / 0 failures** | Gồm vòng verify snapshot: seed từ snapshot rồi replay đối chiếu tip + UTXO trong `test_storage` |
| `python test/attack_simulation.py <bin> .tmp/attack_report25.json 25 star` | **PASS cả 4 kịch bản, exit 0** | 25 serve node thật qua seed trực tiếp tới A: mesh hội tụ tip `aac42d56…` ở height 5, partition node giữa → heal hội tụ cùng tip `4a9c9082…` ở height 8, garbage+flood tại A — sync sau đó vẫn đúng tip, strict client chưa pin bị từ chối. Disk/node trong báo cáo JSON: 3.350–5.800 bytes ở quy mô 8 block |
| Ghi chú quy mô | Topology star hội tụ nhanh nhờ một hop; topology chuỗi 10 node đã PASS ở đợt F42 | Chưa chạy 50/100 node trên máy này |

## Lần chạy kiểm chứng F38 + integration funded đầy đủ

| Hạng mục | Kết quả | Ghi chú |
|---|---|---|
| Build + unit test | **1726 checks / 0 failures** | Gồm canonical height lookup sau fork, prune không đọc body cũ, snapshot tamper/truncate/sai-version/sai-compression đều bị từ chối, legacy v1 snapshot load được |
| `bash test/integration_smoke.sh build/cmake-debug/src/aurelia.exe` | **PASS, exit 0** | Alice sync branch của A → mine 102 → gửi 1000 cho Bob → tạm serve chain của alice (D) để A hard-restart seed từ D và đồng bộ tới 106 → push 107–109 đua với fork pusher mới → kill/restart B → malicious probe tại A; cả ba observer đạt **height=109 cùng tip**, balance của Bob trên storage của C đúng **1000** |

## Lần chạy kiểm chứng F40 (snapshot hardening + explorer address)

| Hạng mục | Kết quả | Ghi chú |
|---|---|---|
| Build + unit test | **1877 checks / 0 failures** | Gồm duplicate-tx-trong-block + mempool conflict trong `test_consensus_edges`; lần chạy đầu fail 1 check do chính sanity mới bắt height index nhân tạo 9 vượt stored count=4 trong fixture legacy — đã sửa fixture về height hợp lệ 3 |
| Explorer address JSON `GET /address/<bob>` trên storage đã sync | `balance:1000, utxos:1, alg:1` | Khớp số dư ví của Bob ở integration smoke |
| Explorer address HTML `/explorer/address/<bob>` | HTTP **200** | Trang liệt kê UTXO + balance |

## Lần chạy kiểm chứng F42 (gossip v3 + attack simulation 10 node)

| Hạng mục | Kết quả | Ghi chú |
|---|---|---|
| Build + unit test | **2003 checks / 0 failures** | Gồm canonical height sau fork, snapshot tamper/truncate/version/compression, legacy v1 load |
| `python test/attack_simulation.py <bin> .tmp/attack_report10.json 10` | **PASS cả 4 kịch bản, exit 0** | 10 serve node chuỗi seed: mesh hội tụ tip `aac42d56…` ở cả hai đầu; kill node giữa (partition) → extend A thêm 3 block → restart heal hội tụ cùng tip `4a9c9082…`; garbage+flood tại A — sync sau đó vẫn đúng tip; strict client chưa pin bị từ chối |
| Disk usage theo node (báo cáo JSON) | 3.350–5.800 bytes/node ở quy mô regtest này (8 block) | Số liệu thật từ thư mục storage của từng node, không phải ước lượng |

## Lần chạy kiểm chứng F42 (parallel mining, mempool expiry, orphan pool, attack simulation)

| Hạng mục | Kết quả | Ghi chú |
|---|---|---|
| Build + unit test | **2003 checks / 0 failures** | Gồm `test_mempool_expiry` (purge hết hạn gỡ xung đột) và `test_orphan_block` (child đến trước, parent đến sau thì orphan tự connect) |
| `python test/attack_simulation.py` (5 serve node thật, topology chuỗi A←B←C←D←E) | **PASS cả 4 kịch bản**, báo cáo `.tmp/attack_report.json` | mesh5 hội tụ cùng tip; partition (kill C) → extend A → heal C hội tụ cùng tip; garbage+flood tại A — node sống, sync sau đó đúng tip; strict client chưa pin bị từ chối (`peer identity not trusted`) |
| Parallel mining | Bao phủ bởi toàn bộ unit test đào block hiện có (đều PASS) | Không đổi ngữ nghĩa nghiệm: tổng lượt thử toàn cục vẫn ≤ `max_tries` nhờ atomic chunking |

## Lần chạy kiểm chứng F41 (dial lifecycle + address index/history + stats)

| Hạng mục | Kết quả | Ghi chú |
|---|---|---|
| Build + unit test | **1880 checks / 0 failures** | Gồm history theo locking script (3 coinbase, height 1 và 3) trong `test_storage` |
| `aurelia.exe stats .tmp/wf_chain` | height=106, issued=20153603349, utxos=107, sampled=107, timespan=63600s, rate hex=0 | Rate=0 ở regtest vì work/block=1 và cửa sổ dài — ước lượng trung thực theo công thức work/time, không phải số bịa |
| `GET /address/<bob>` trên storage đã sync | `balance:1000, utxos:1, txs:[{height:106, txid khớp giao dịch đã gửi}]` | Address index mới hoạt động trên DB cũ đã có từ trước khi index xuất hiện? Không — storage wf_chain được tạo trước address index, fallback scan đã trả đúng kết quả |
| Ghi chú thiết kế phát hiện qua smoke | Pusher chỉ gửi block mới đào, không gửi lại lịch sử | Luồng đúng để đưa chain funded vào mạng: sync node nhận về chain đó trước (qua serve tạm trên chính storage), rồi mới push block mới |

## Lần chạy kiểm chứng F39 (consensus edges + dial lifecycle)

| Hạng mục | Kết quả | Ghi chú |
|---|---|---|
| Build + unit test | **1873 checks / 0 failures** | Gồm `test_consensus_edges` mới: BigUInt underflow/div-zero ném exception, PoW biên `hash==target`, future timestamp bị từ chối, target tí hon bị từ chối, supply ở height cực trị, median even-window = upper median, double-spend cùng block bị từ chối trong khi tx đơn lẻ vẫn valid |
| Regression smoke AUTH2 2 node (serve+push+sync, không TLS env) | **height=3, exit 0** | Đường machine-to-machine không đổi sau khi thêm dial failure cap |

## Lần chạy kiểm chứng F38 + integration tự động (`test/integration_smoke.sh`)

| Hạng mục | Kết quả | Ghi chú |
|---|---|---|
| Build + unit test | **1726 checks / 0 failures** | Gồm canonical height lookup, prune không đọc body cũ, legacy v1 snapshot load |
| `bash test/integration_smoke.sh build/cmake-debug/src/aurelia.exe` | **PASS, exit 0** | 3 node: A seedless, B seed=A, C seed=B; 2 pusher song song tạo fork race tại A; kill/restart B (partition/heal); malicious probe (garbage + frame cụt + 80 kết nối giữ) — server sống, observer sync từ A/B/C đều **height=3 cùng tip** |
| Snapshot bench (dữ liệu thực tế hơn) | ratio **0.318**, load ~1.53ms | Locking script commitment bán ngẫu nhiên thay vì lặp byte |
| Linux CI | **Đã chuẩn bị, chưa chạy** | Workflow gồm integration step; chưa có bằng chứng chạy trên GitHub (EXTERNAL) |

## Lần chạy kiểm chứng phạm vi + reproducible build (F34)

| Hạng mục | Kết quả | Ghi chú |
|---|---|---|
| Rà soát phạm vi trên toàn bộ `src/` | Không có implementation ngoài phạm vi | Chỉ false-positive theo tên biến (`index`, `uint`); không xóa code core nào |
| Cắt hạng mục ngoài phạm vi khỏi roadmap/tài liệu | Xong | GUI/mobile/hardware wallet, mining pool, light client, payment channels, atomic swaps, multisig, smart contract, DeFi/sàn — đã gỡ khỏi `BAN_KE_HOACH.md`, `doc/MINING.md`, `docs/PROJECT_PLAN.md` |
| Hai clean build release (preset + thư mục sạch `build/r2`, `SOURCE_DATE_EPOCH=1735689600`) | **SHA256 trùng khớp tuyệt đối**: `b3f3816ebca3f83d0cbb703212292127b1520e873a245da664bf7d769599fb35` | Cùng máy/toolchain; chưa kiểm chứng khác máy |
| Benchmark release lib | retarget ~48.5µs/op; header hash ~1.52µs/op (~0.658 MH/s) | Đo trên thư viện release hiện tại |
| Wallet tích hợp: `wallet new` ×2, `mine 105`, `wallet send 1000`, `wallet balance` hai phía | **PASS** | Bob spendable = 1000, đúng số tiền gửi; alice còn 1.330.898.586 (7 UTXO mature) |
| Release script + `sha256sum -c` | PASS, **unsigned** | Chưa có GPG signing key (EXTERNAL) |

## Lần chạy kiểm chứng tích hợp đa node (fork race + partition/heal) và CI

| Hạng mục | Kết quả | Ghi chú |
|---|---|---|
| 3 serve nodes (A seedless, B seed=A, C seed=B), AUTH2 tofu mặc định | Khởi động + handshake OK | Identity file riêng từng node qua env |
| 2 pusher song song cùng push 3 block lên A (fork race tại genesis) | A chọn một nhánh height=3 | Block nhánh thua được lưu side-branch, không crash |
| Observer sync từ A / từ C / từ B sau heal | **Cùng tip `0b1a166f…`, height=3** | Ba điểm quan sát nhất quán sau fork |
| Partition: kill B, restart B cùng storage+identity | B tự re-sync qua seed định kỳ, đạt cùng tip | Heal sau partition cục bộ |
| Rà soát log leakage (grep cerr/cout/printf với secret/password) | **Không có match** | Private key không xuất hiện trong log qua các đường này |
| CI workflow `.github/workflows/ci.yml` | Đã chuẩn bị, **chưa chạy trên GitHub** | EXTERNAL: môi trường này không có quyền/máy Linux |

## Lần chạy kiểm chứng F30/F31 (AUTH2 + gossip mesh)

| Hạng mục | Kết quả | Ghi chú |
|---|---|---|
| Build + unit test (gồm `test_peer_auth_helpers`) | PASS, **1694 checks / 0 failures** | Identity load-or-create ổn định, trust tofu học pin, strict từ chối key lạ |
| Mesh tofu 3 node: A ←push— P, B seed=A tự hội tụ sau ~18s, C seed=B | **PASS** | Mỗi node có ML-DSA-65 identity riêng; handshake AUTH2 hai chiều |
| Gossip propagation: peer book của C | Chứa `127.0.0.1:18571` (A) và `127.0.0.1:18572` (B) | C học A qua `kGetAddr` từ B dù seed ban đầu chỉ có B |
| `sync` từ C vào storage tươi | **height=5, exit 0** | |
| Strict mode chưa pin key của A | **Exit 1**: `peer identity not trusted (strict mode; pin missing from trust file)` | Từ chối đúng thiết kế |
| Regression legacy (không env auth): serve+push+sync | **height=3, exit 0** | Đường PSK/plain cũ không đổi hành vi khi mode off (thời điểm F30/F31; PSK đã bị loại bỏ ở F32, xem mục dưới) |

## Lần chạy kiểm chứng F32/F33 (PSK removal, per-IP cap, auto-prune, explorer, consensus vectors, crash/adversarial smokes, release)

| Hạng mục | Kết quả | Ghi chú |
|---|---|---|
| Build + unit test | PASS, **1702 checks / 0 failures** | Gồm 8 difficulty vectors mới suy ra độc lập từ công thức AUR-DIFF-1 |
| Benchmark (debug build, `.tmp/bench.cpp`) | retarget ~749µs/op; header hash ~9.0µs/op (~0.111 MH/s) | Số debug `-O0`, chỉ để so sánh tương đối chi phí; không phải throughput production |
| Crash test: `kill -9` serve sau push 5 block, restart cùng storage | **Khôi phục height=5** | Sync từ node đã restart đạt height=5, exit 0 |
| Malicious probe: garbage 4KiB, frame cụt khai payload 4MiB, 80 kết nối giữ đồng thời | Server vẫn sống, sync sau đó đúng height=5 | Per-IP cap 8 + peer cap 64 + deadline phát huy tác dụng |
| Explorer: `/explorer`, `/explorer/block/<tip>`, `/explorer/tx/<txid>` | **200 / 200 / 200** | Recent-blocks list + lookup form + trang block/tx riêng |
| Release: `scripts/make_release.sh .tmp/release-dist` | PASS, `sha256sum -c` OK | `aurelia.exe` 6.537.216 bytes, SHA256 `7c8e4474…e33`; **unsigned** vì chưa cấu hình GPG key |

## Lần chạy kiểm chứng directive mới (fuzzing thay thế + probe platform)

| Hạng mục | Kết quả | Ghi chú |
|---|---|---|
| Probe libFuzzer (`-fsanitize=fuzzer,address`) | **Không hỗ trợ** | clang: `unsupported option '-fsanitize=fuzzer' for target 'x86_64-w64-windows-gnu'` |
| Probe ThreadSanitizer (`-fsanitize=thread`) | **Không hỗ trợ** | clang: `unsupported option '-fsanitize=thread' for target 'x86_64-w64-windows-gnu'` |
| Probe WSL | **Chưa cài** | `REGDB_E_CLASSNOTFOUND` — không có đường Linux cục bộ |
| Mutation fuzz driver (mới, `fuzz/fuzz_mutation_driver.cpp`) + 6 seed hợp lệ, ASan/UBSan, 300.000 vòng | **PASS, exit 0** | Không crash, không báo cáo sanitizer; driver bao phủ deserialize tx/block/net-message/hello + parse locking script |
| Unit test | **1676 checks / 0 failures** (lần chạy trước đó trong cùng chuỗi) | Không đổi code nguồn ngoài driver mới trong lần chạy này |

## Lần chạy kiểm chứng connection-manager + F44 (ban refinement)

| Hạng mục | Kết quả | Ghi chú |
|---|---|---|
| Attack simulation 5 node (trước sửa F44) | **FAIL** | `malicious_flood: pass=False, tip=None`; `invalid_auth_rejected` detail chỉ còn `sync failed: recv failed` — ban IP 300s đếm cả flood holders gửi 0 byte, khóa nhầm mọi client localhost hợp lệ |
| Sửa F44: chỉ đếm handshake failure khi `rx_bytes()>0` | — | Garbage gửi dữ liệu thật vẫn tích lũy tới ngưỡng 10; kết nối idle đóng sớm không còn đầu độc IP dùng chung |
| Attack simulation 5 node (sau sửa, `.tmp/attack_report_cm2.json`) | **PASS cả 4 kịch bản** | Mesh hội tụ, partition/heal, malicious flood giữ sync được, invalid-auth đúng chi tiết `peer identity not trusted (strict mode; pin missing from trust file)` |
| Integration smoke funded 3 node (`test/integration_smoke.sh`) | **PASS** | Fork race + partition/heal + malicious probe; bob spendable đúng 1000 trên storage của observer C |
| Unit test | **2006 checks / 0 failures, exit 0** | Chạy từ repo root |
| Release build (`cmake-release`) | **exit 0** | Binary chạy `info 2` đúng chain params/regtest genesis |
| Phase 5 đối chiếu đa node: `stats` trên 3 serve node (A/B/C) + 3 observer của integration workdir | **Khớp tuyệt đối** | Cả 6 storage cho output byte-identical (md5 trùng): cùng tip `225cf6…`, `issued=20153603349`, `utxos=107`, `chainwork_hex=6b` — bằng chứng tip/UTXO/supply khớp nhau giữa các node độc lập sau fork race + partition/heal |

## Lần chạy kiểm chứng F45 (real-chain benchmark + crash campaign + explorer hashrate)

Đĩa trước khi chạy: C: 0 GB trống (không đụng vào), D: 83.17 GB trống. Mọi build/log/test data nằm trên D: (`D:\Aurelia\.tmp`, `build/`).

### Snapshot benchmark trên chain thật (`.tmp/bench_real.cpp`, regtest, mining + giao dịch thật)

Chain thật tạo bằng CLI: 1001 block (các lần `mine` + 3 `wallet send` thật giữa 2 ví) rồi mở rộng thêm 3999 block đào → **5000 block, 5003 UTXO, 1004 tx lúc 1001 block / ~5003 tx logic (trên đĩa còn 1001 tx trong cửa sổ chưa prune sau auto-prune tại 5000)**. Số đo tại 1001 block: snapshot record 46,375 B (compressed payload 46,327 B), raw inner 86,403 B, **ratio 0.5362**, store 5.0 ms, load 5.7 ms, restore-init 29.8 ms, DB 852,712 B, peak working set 10.9 MB. Tại **5000 block / 5003 UTXO**: record 231,437 B (payload 231,389 B), raw 430,489 B, **ratio 0.5375**, store 22.0 ms, load 29.2 ms, restore-init 52.5 ms, DB 3,013,614 B, peak WS 15.5 MB, CPU 0.81 s. Digest toàn bộ UTXO trước/sau snapshot-restore khớp tuyệt đối ở cả hai mốc. Ratio trên dữ liệu thật (0.54) cao hơn synthetic 20k UTXO (0.318) vì locking script thật ít lặp lại hơn — ghi nhận trung thực, không đổi format để làm đẹp số. Quy mô giới hạn bởi thời gian đào (~45 block/s do fsync mỗi block) chứ không phải đĩa.

### Pruning/snapshot crash campaign (`.tmp/crash_campaign.py`, fault-injection build `-DAURELIA_FAULT_INJECT=ON`)

8 điểm crash đặt tại các giai đoạn thật của chuỗi snapshot→prune: `append_before_write` (count=950), `append_after_write` (951), `snap_before_write` (1000, prune=0), `snap_after_write` (1000, prune=0), `auto_after_snapshot` (1000, prune=0), `prune_before_write` (1000, prune=0, body đầu còn đọc được), `prune_after_write` (1000, **prune_through=899**, body đầu đã bị xóa đúng thiết kế), `auto_after_prune` (như trên). Tại mỗi điểm: abort giữa chừng → kiểm tra offline (block_count/prune_through/loadable first+last đúng kỳ vọng từng điểm) → restart binary thường seed từ pusher → node đồng bộ lại đúng các block còn thiếu → push tiếp 5 block → **digest toàn bộ UTXO khớp pusher**. Disk-fail mô phỏng (không làm đầy đĩa thật): fail write đầu tiên (append đầu lỗi, height giữ 950), fail snapshot write (#51, count=1000 nhưng prune_through=0 và không mất dữ liệu), fail prune write (#52, snapshot tốt, prune không xảy ra) — cả 3 đều restart+đồng bộ+khớp digest. Kill -9 tương đương (`TerminateProcess`, không chạy destructor) giữa lúc push: PASS cùng quy trình recovery. **12/12 PASS** (chạy thành 2 đoạn bằng cùng một binary: đoạn 1 timeout 580s dừng ở case thứ 10, đoạn 2 chạy 3 case còn lại PASS; một lần chạy lại toàn bộ duy nhất không kịp trong giới hạn 600s của công cụ). Không tuyên bố power-loss durability: `abort()`/kill chỉ kiểm chứng tính nguyên tử của LevelDB batch + WAL recovery, không kiểm chứng fsync xuống platter trên mất điện thật.

### Explorer hashrate + RPC `/stats`

Trước sửa: node đã prune/snapshot-restore cho `sampled_blocks=1, est=null` (đi bộ in-memory chain). Sau sửa (đi bộ theo chiều cao qua canonical index): trên chain 5000 block đã prune, `sampled_blocks=1001, sample_timespan_seconds=600000, est_hashrate_hps=0` (regtest work/block=1 nên 0 là đúng số nguyên). Explorer hiển thị "est. hashrate" (đơn vị co giãn + số H/s chính xác) và "hashrate sample" ghi rõ ước lượng từ targets+timestamps, không phải đo mining thật; trường hợp thiếu lịch sử hiện n/a. Nguồn dữ liệu: chính chainstate/storage của node qua cùng một phép tính với CLI `stats`.

### Full UTXO consistency (thay thế so sánh vài trường stats)

Lệnh `utxodigest [storage]`: SHA3-256 trên toàn bộ UTXO đã canonicalize (outpoint, value, locking script, height, coinbase flag). Integration smoke funded 3 node chạy lại PASS; digest của **cả 6 storage (A/B/C + obsA/obsB/obsC) khớp tuyệt đối** `2e41d8d9…`. Digest cũng khớp giữa bản build debug và release trên cùng chain 5000 block (`b0ade7cb…`).

### Kiểm chứng khác đợt này

| Hạng mục | Kết quả |
|---|---|
| Unit test | **2022 checks / 0 failures** (thêm test digest canonical/nhạy từng trường + snapshot disk-guard bằng env) |
| Attack simulation 5 node (sau deny-list) | **PASS cả 4 kịch bản** |
| Release build | **exit 0**, digest khớp debug build |
| Reproducible build (đợt toàn quyền): hai build tree độc lập `cmake-release` + `cmake-release2` | **Bitwise identical** | Không đặt `SOURCE_DATE_EPOCH`: hai exe chỉ khác đúng 4 byte PE TimeDateStamp (offset 129 + bản sao ở 5323781). Đặt `SOURCE_DATE_EPOCH=1735689600` cho cả hai lần build → sha256 trùng tuyệt đối `2175e96d…`. Đã cố định mặc định này trong `scripts/make_release.sh` |
| TLS negotiation thật (RPC autoprovision, `openssl s_client`): ép TLS 1.3 / 1.2 / 1.1 | **1.3 ✓, 1.2 ✓, 1.1 bị từ chối** | Ép `-tls1_3` → `Protocol: TLSv1.3`; `-tls1_2` → TLSv1.2 với ECDHE-RSA-AES256-GCM-SHA384; `-tls1_1` → handshake fail (rc=1). Min-version 1.2 trong code được thực thi thật bởi OpenSSL phía server |
| Fuzz standalone (mutation, 200000 iterations, code F45/F46) | **PASS exit 0** | `aurelia_fuzz_deserialize.exe` trên bản build hiện tại; coverage-guided libFuzzer vẫn BLOCKED-platform (Windows/MinGW) như đã ghi |
| Soak 3 thợ đào (1500s liên tục, `.tmp/soak3miners.py`) | **Hoàn thành thời lượng, phát hiện lỗi F46** | 1432 vòng push (3 miner luân phiên đào+push 3 block/vòng vào 3 serve node A/B/C), 285 lần miner resync, 6 lần kill-9+restart node B giữa chừng, 8 transfer ví↔ví hoàn tất (888–37.862 đơn vị nhỏ nhất) kèm 8 lần skip do fork-view của miner chưa có UTXO chi tiêu được. Cuối soak các node **chưa hội tụ** (A=304, B=309, C=270, digest khác nhau): topology seed một chiều (B→A, C→B) khiến block push thẳng vào B không về A, và `sync_from_peer` cũ không chữa được tip đã diverged ("first header does not extend local tip") — xem F46. Sau sửa F46, epilogue trên chính các storage đó (A và C seed từ B) hội tụ tuyệt đối: cả A/B/C/observer cùng height=309, tip `72bf0d79…`, issued=58749541672, **digest toàn bộ UTXO `8957ae9c…` khớp cả 4**, khớp cả giữa bản debug và release. Một lần soak thử đầu (thiết kế script lỗi: push 1 block không lan truyền fork + parser balance crash) đã bị hủy sau ~700s và không dùng làm bằng chứng. Thời lượng 1500s là giới hạn của phiên làm việc này (mỗi lệnh nền tối đa bị cắt ở 600s); script chạy tiếp được bằng `python .tmp/soak3miners.py 10800` cho trọn 3 giờ. |

### F47: orphan-persist brick (lỗi nghiêm trọng tìm thấy live trong soak 3h)

Trong soak, node C ngừng khởi động được: mọi lần restart đều `init failed: unknown parent block`. Nguyên nhân gốc: `accept_block_persist` chỉ ghi block được gọi trực tiếp; orphan được chain nhận qua retry trong cùng lượt gọi chỉ tồn tại trong bộ nhớ — block con của orphan đó được ghi xuống đĩa mà thiếu parent, nên replay sau restart chết vĩnh viễn. Node C hỏng tại append index 424 (đã xác nhận bằng binary đã sửa với thông báo lỗi mới chỉ rõ index + cách khôi phục). Bản sửa: `accept_block` trả về danh sách mọi block đã vào index kèm spent-list theo đúng thứ tự cha→con; `accept_block_persist` ghi tất cả; sync không còn coi "duplicate block" là tử. Regression unit `test_orphan_persist` (+21 checks, tổng 2043 PASS): nhận b2→b1→b3 rồi restart phải lên đúng tip. Recovery cho DB đã hỏng: đồng bộ vào storage tươi từ peer — kiểm chứng trên chính storage C: sync từ B lên height 350 thành công, digest tính được bình thường. Soak 3h vẫn đang chạy binary cũ (C nằm chết như bằng chứng live; A/B tiếp tục đào/chuyển tiền bình thường, các lần chaos-restart B đều hồi phục).

**Soak 3 giờ (đợt toàn quyền):** chạy từ 05:49:57 với mục tiêu 10.800s; dừng ở ~6.380s theo chỉ đạo chốt-hạ của chủ dự án. Trong khoảng đó: >1020 vòng log (mỗi vòng 1 miner đào+push 3 block), **63 chu kỳ transfer hoàn tất**, 22 lần kill-9+restart node B, 0 exception trong script soak. Node C brick từ sớm do F47 (binary cũ) và nằm chết suốt phần còn lại — bằng chứng live của lỗi; A/B đào, fork, reorg và chuyển coin liên tục. Epilogue chốt bằng binary đã sửa F47: A hợp lệ ở height 571, B hợp lệ ở 491 (fork-aware sync tìm tổ tiên chung 446 rồi reorg về chain của A), C khôi phục bằng đồng bộ vào storage tươi từ A. Kết quả cuối: **A = B = C-khôi-phục = observer cùng height 571, cùng tip `a6705928…`, issued 108562798518, digest toàn bộ UTXO `8373320d…` khớp cả 4** (và khớp với bản release sau khi build lại). Số dư chi tiêu được trên chain canonical cuối: miner1 24.336.796.074, miner2 950.598.281, miner3 1.140.420.199 (đơn vị nhỏ nhất) — gồm các khoản chuyển qua lại đã xảy ra trên các branch thắng. Chạy lại trọn 3 giờ bất cứ lúc nào bằng `python .tmp/soak3miners.py 10800`.

**Soak v3 (3600s, binary đã sửa F47+F46): PASS trọn vẹn theo chính assert của script.** 845 vòng push, 168 resync miner, **34 transfer hoàn tất, 13 lần kill-9/restart, node C sống khỏe suốt thời gian** (không brick). Kết thúc: A = B = C = observer cùng height 474, tip `c6c92640…`, issued 90120514797, **digest toàn bộ UTXO `5984f98b…` khớp cả 4, `all_digests_equal=True`** — lần đầu tiên soak tự hội tụ không cần epilogue thủ công, nhờ fork-aware sync + orphan-persist fix. Số dư cuối: miner1 23575992348, miner2 570600476, miner3 570078831 đơn vị nhỏ nhất. (Danh sách errors của script chủ yếu là rc khác 0 của lệnh push khi serve từ chối block fork thua — hành vi đúng, đã ghi nhận dài 50 mục.)

### F46: fork-aware header sync (lỗi tìm thấy từ soak)

`sync_from_peer` cũ chỉ đồng bộ được khi tip cục bộ là tổ tiên của tip peer; hai node chấp nhận hai branch khác nhau ở cùng chiều cao (fork race điển hình khi block được push trực tiếp vào từng node) thì seed sync fail vĩnh viễn và mạng kẹt phân kỳ. Bản sửa: probe hash block của peer tại chiều cao tip cục bộ qua `kGetBlock`; nếu lệch, binary-search tổ tiên chung cao nhất (hash theo chiều cao so với `ancestor_at_height` cục bộ) rồi đồng bộ từ ngay trên tổ tiên đó — block đầu tiên sau fork kích hoạt reorg trong `accept_block_persist`. Fork point dưới snapshot horizon (ancestor không còn trong bộ nhớ) thì báo lỗi rõ ràng "resync required" thay vì treo. Regression: epilogue hội tụ ở trên (tổ tiên chung tìm được ở height 120), attack simulation 5 node PASS, integration smoke PASS với binary đã sửa.


### F48: CI Linux bị chặn bởi scope token (EXTERNAL) + sửa SIGPIPE trên Linux + kiểm chứng sau sửa

**Workflow chưa lên được GitHub — blocker nằm ngoài repo, đã chứng minh bằng log.** Token hiện tại (`gh auth status`) chỉ có scopes `gist, read:org, repo`, thiếu `workflow`. `git push origin main` chứa commit workflow `5341b29` bị GitHub từ chối nguyên văn: `refusing to allow an OAuth App to create or update workflow .github/workflows/ci.yml without workflow scope` (`.tmp/f48_push_workflow.log`). Remote `main` chấm dứt ở `06183e0`; `GET .../contents/.github/workflows/ci.yml` trên remote trả 404 và `gh run list` không có run CI nào. Mở khóa: người dùng chạy `gh auth refresh -h github.com -s workflow` rồi `git push origin main` — commit workflow chờ sẵn ở local. Trước lần push đầu tiên, workflow đã được kiểm toán tĩnh và sửa hai lỗi chắc chắn làm job đỏ: (1) `SOURCE_DATE_EPOCH` đưa lên cấp job để hai bản build của bước reproducible cùng epoch (trước đây chỉ bản rebuild có epoch nên `cmp` không thể khớp); (2) bước fuzz tìm thư mục chứa `libcrypto.a` thay vì hardcode `lib64`, link thêm `-ldl`; cả hai job thêm `build-essential perl` cho OpenSSL 3.5 build từ source. YAML parse PASS. **CI Linux, libFuzzer coverage-guided và TSan chưa chạy** — không tuyên bố ngược lại.

**Lỗi Linux phát hiện qua kiểm toán, đã sửa ở gốc:** `send_all` (`src/net/net.cpp`) không dùng `MSG_NOSIGNAL` và tiến trình không bỏ qua `SIGPIPE` — trên Linux peer đóng kết nối giữa chừng giết cả tiến trình node (Windows `send` trả lỗi bình thường). Sửa: POSIX dùng `MSG_NOSIGNAL`, `main()` đặt `SIGPIPE=SIG_IGN` trên POSIX (bao phủ cả `SSL_write`). Commit `06183e0` đã push `main`. Quét kèm: không lệch hoa/thường ở `#include` tương đối, API Windows-only đều sau `#ifdef _WIN32`. Máy này không có WSL (`REGDB_E_CLASSNOTFOUND`) lẫn Docker nên không có đường Linux cục bộ; nhánh POSIX đối chiếu bằng code, không khẳng định đã biên dịch trên Linux.

**Kiểm chứng cục bộ sau sửa** (build dir riêng, không đụng tiến trình soak đang chạy): Debug + Release build PASS; unit test **checks=2045 failures=0**; integration smoke với release binary **PASS** (tip `a9b1f4da…`). Soak v3 xem đoạn trên (PASS, không cần epilogue). Lưu ý soak v3 chạy binary trước commit SIGPIPE — thay đổi F48 không đổi hành vi trên Windows, và soak dài tiếp theo nên chạy bằng binary mới.


### F49: Linux CI xanh trên GitHub-hosted runner (run 48577417755)

Sau khi người dùng duyệt quyền `workflow` qua device flow, workflow CI được push
lên `main` và chạy thật trên `ubuntu-latest`. Bốn lần chạy đầu fail ở bốn lỗi
Linux thật liên tiếp — mỗi lỗi được sửa ở gốc, không bỏ job/test nào:

1. **Run 48573612947 — LP64 `randombytes` xung đột kiểu.** Shim
   `randombytes_sodium.cpp` định nghĩa `randombytes(uint8_t*, size_t)` sau khi
   include `<sodium.h>` (khai báo `randombytes(unsigned char*, unsigned long long)`).
   Windows/MinGW trùng kiểu nên không lộ; Linux LP64 (`size_t` = `unsigned long`)
   bị clang từ chối. Sửa: shim chỉ forward-declare `sodium_init`/`randombytes_buf`
   đúng chữ ký libsodium, không include `sodium.h`.
2. **Run 48574471044 — thư viện import Windows lọt vào link Linux.** Build system
   chọn `src/libsodium/libsodium.dll.a` chỉ bằng `EXISTS`, nên linker ELF nhận
   object PE. Sửa: chỉ dùng bản vendored trên `WIN32` (cả import-lib lẫn bước
   copy DLL sau build); Linux đi đường pkg-config/system libsodium.
3. **Run 48575359573 — symbol SHA3 của libsodium 1.0.22 không có trong distro 1.0.18.**
   Header vendored là libsodium 1.0.22 (`crypto_hash_sha3*`), Ubuntu chỉ có 1.0.18.
   Sửa ở gốc: `src/crypto/hash.cpp` chuyển SHA3-256/512 sang OpenSSL EVP
   (đầu ra FIPS 202 giống hệt mọi provider; kiểm chứng local: 2050 checks PASS
   và genesis regtest giữ nguyên `226f65f5…`). Các symbol libsodium còn lại
   (sign/pwhash/secretbox/memzero/randombytes_buf) đều có từ 1.0.18.
4. **Run 48576390428 — unit test chết vì giả định thư mục làm việc.** Test dùng
   path tương đối `build/*.aub` (chạy tay từ repo root thì PASS), nhưng `ctest`
   chạy trong `build/test/` nên thư mục cha không tồn tại, `initialize_with_storage`
   fail và test abort. Sửa: `BlockStorage::open` tự tạo thư mục cha của storage path
   (hành vi thân thiện cho cả CLI); tái hiện được local bằng cách chạy binary từ thư mục con.

**Run 48577417755 (commit `bc82c00`): SUCCESS cả hai job** —
`linux-release`: Build + Unit tests + Integration smoke + Reproducible build đều PASS,
hai binary trùng SHA256 `86f1215e…`, artifact `aurelia-linux-release` đã upload.
`linux-fuzz-tsan`: ASan/UBSan build + unit test (detect_leaks=1) PASS;
**libFuzzer coverage-guided chạy thật 120s: `Done 2854506 runs in 121 second(s)`, không crash**;
TSan build + unit test PASS. Đây là lần đầu tiên coverage-guided fuzzing và
ThreadSanitizer thực sự được thực thi trên mã nguồn này (trước đây BLOCKED-platform
trên Windows/MinGW). Ghi chú hạ tầng: actions còn cảnh báo Node.js 20 deprecation
(chạy được, sẽ tự chuyển Node 24) — không ảnh hưởng kết quả.
Liên kết run: https://github.com/nguyennhuthiet27032007-ctrl/aurelia/actions/runs/48577417755


### F50: network separation (mainnet/testnet/regtest)

Triển khai lõi tách mạng: `ConsensusParams` mang danh tính mạng đầy đủ
(chain_id, magic, prefix, genesis timestamp, ports, data-dir);
`select_params`/`params_by_network_name` từ chối giá trị lạ; CLI
`--network`/env chọn mạng (mặc định regtest giữ tương thích, không rơi về
mainnet); framing magic theo mạng trong `TcpConnection`; hello v4/v5 mang
`genesis_hash` và được `perform_hello` kiểm tra chain_id+genesis, đồng thời
đưa vào AUTH2 challenge đã ký; storage đóng dấu `meta/chain_id` và từ chối
mở nhầm mạng (DB cũ chưa dấu được coi là regtest); địa chỉ ví theo prefix
từng mạng và bị từ chối chéo hai chiều ở wallet send/RPC/explorer;
RPC `/info`/`/stats` và explorer hiển thị `network`+`genesis`; listener
dual-stack IPv6 (fallback IPv4) và endpoint `[ipv6]:port` cho peer book/seed.
Kiểm chứng local: unit **2093 checks PASS** (thêm kiểm thử genesis pinning,
magic chéo, hello genesis/legacy, prefix chéo, storage stamp); sync IPv6
loopback trên testnet PASS; client regtest nối server testnet bị từ chối
`bad magic (wrong network?)`; integration smoke PASS với release binary.
Giá trị nhận diện testnet vẫn là PROPOSED (`docs/PUBLIC_TESTNET_PARAMETERS.md`),
chưa tạo genesis testnet chính thức, mainnet genesis/consensus không đổi.
Linux CI đợt F50: **run 48583611607 SUCCESS cả hai job** (release 7m47s gồm
unit+integration+reproducible; fuzz-tsan 4m28s gồm ASan/UBSan unit, libFuzzer 120s,
TSan unit) — https://github.com/nguyennhuthiet27032007-ctrl/aurelia/actions/runs/48583611607


### F52: nghiên cứu lõi + dọn dẹp + tối ưu xác thực (benchmark xem Phần IV của CORE_RESEARCH_F52)

**Dọn dẹp:** xoá gói `miner/` prototype cũ (binary không build từ source hiện
tại, CLI `minehere`/BIP39 không tồn tại trong code — bằng chứng grep 0 tham
chiếu từ src/CMake/CI), `emission-schedule.csv` (không tham chiếu, số liệu
không khớp mô hình cung hiện tại) và `favicon.png` (tàn dư web đã gỡ).
Đã kiểm tra và giữ lại toàn bộ header vendored (glob/umbrella include) cùng
`fuzz/fuzz_mutation_driver.cpp` (công cụ fuzz thủ công đã ghi trong đợt trước).

**Tối ưu 1 — signature-verify cache:** memoize có giới hạn (8192) phép kiểm
chữ ký thuần theo SHA3 của toàn bộ tuple; cùng input xác thực ở mempool và
block (và sau reorg) không còn trả giá verify ML-DSA lặp lại.

**Tối ưu 2 — song song tiền-xác-thực trong validate_block:** resolve coin
tuần tự trên scratch view, verify chữ ký song song theo chỉ số, áp dụng và
báo lỗi tuần tự nguyên xi như bản cũ (`AURELIA_VALIDATE_THREADS=0` tắt).
Unit test equivalence mới: block 16 spend hợp lệ PASS, block sửa chữ ký ở
tx giữa bị từ chối đúng `signature verification failed`.

**Prototype — UTXO accumulator (MMR):** module độc lập ngoài consensus với
membership/spent proofs, rollback theo checkpoint và rebuild-from-view;
property test PASS các tính chất trên. Chưa nối vào snapshot/production.

**Benchmark (Windows, cùng máy/workload):**
Windows, cùng máy/workload (`.tmp/bench_f52.cpp`, binary Debug-config):
- ML-DSA-65 verify: cold distinct **314µs/op** → cache-warm lặp lại **62–65µs/op** (**~5×**).
- validate_block 64 spend ML-DSA/block ×30 block riêng biệt: tuần tự
  **26.7ms/block** → song song 8 luồng **9.3ms/block** (**~2.9×** lượt đo
  liên tiếp gần nhất; một cặp đo khác ghi 56.6→9.7ms/**~5.8×** — biên độ dao
  động theo tải máy, cả hai đều giữ ok=30/30). `AURELIA_VALIDATE_THREADS=1`
  cho đường tuần tự trên cùng binary.
- Accumulator: append 100.000 UTXO ~746ms (7.5µs/op gồm leaf-hash + lưu
  internal nodes); proof generate+verify mẫu 1000 proof tại n=100k:
  **67.6ms tổng (~68µs/proof)** sau khi thêm internal-node store + leaf-index
  (trước tối ưu: 1188ms do segment recompute + scan tuyến tính).

Linux CI đợt F52: **run 48592120731 SUCCESS cả hai job** (release 4m24s,
fuzz-tsan 5m02s gồm ASan/UBSan + libFuzzer 120s + TSan trên code song song mới)
— https://github.com/nguyennhuthiet27032007-ctrl/aurelia/actions/runs/48592120731

Unit test sau F52: **2422 checks / 0 failures** (từ 2093; tăng từ test
equivalence song song hoá và accumulator). Nghiên cứu đối chiếu và phân
loại ý tưởng: `docs/CORE_RESEARCH_F52.md`.


### F53: compact block relay, validation pipeline, cache hardening, MMR persistence

**Compact block relay (BIP152-style):** `sync_from_peer` thử một lần lấy block
dạng compact với peer v6+ (header + coinbase đầy đủ + short-id 8B/tx =
SHA3-512("AUR-CB-SHORTID-v1"‖txid)[0..8]); thiếu tx nào thì xin đúng các
index đó qua `kGetBlockTx`; dựng lại block và kiểm tra header hash khớp
header đã validate trong batch trước khi qua `accept_block_persist`
(validation đầy đủ như cũ — compact chỉ là vận chuyển). Short-id trùng
nhau (trong block hoặc trong mempool đích) được coi là thiếu và giải quyết
bằng xin-theo-index, không đoán. Mọi thất bại của lượt compact đều rơi về
một lần fetch full block duy nhất (retry có giới hạn). Server trả full block
cho peer <v6. Hello version: 6 = compact, 7 = compact+gossip.
Kiểm chứng sống: chain 121 khối có spend tx đồng bộ sang storage tươi,
digest khớp tuyệt đối; client regtest→server testnet vẫn bị từ chối từ F50.

**Validation pipeline:** (1) Merkle một lượt — `merkle_root_checked` tính
leaf-hash một lần cho cả kiểm tra mutation lẫn root trong `validate_block`
(trước đây txid tính 2 lần, leaf hash 2 lần); equivalence test với cặp hàm
cũ trên nhiều danh sách gồm cả mẫu mutated. (2) Phase A của song song hoá
(sig pre-verify F52) dùng read-through overlay thay vì chép toàn bộ UTXO
set làm scratch — phase C vẫn giữ nguyên CoinsView/work như cũ.

**Cache hardening (kết quả đo):** giữ một khoá duy nhất — đo co giãn verify
song song distinct cho thấy throughput tổng 8 luồng vẫn tăng ~4.4× so với
1 luồng warm (khoá chỉ giữ lúc tra map, việc verify nặng nằm ngoài khoá),
nên sharding không có lợi đủ để thêm phức tạp. Bổ sung chốt chặn: input
lệch cỡ kỳ vọng của thuật toán thì bỏ qua cache và đi thẳng đường verify
từ chối theo cỡ (không hash dữ liệu quá cỡ của bên gửi để làm key).
Giới hạn 8192 mục + xả toàn bộ khi đầy giữ bộ nhớ ~1–2MB kể cả khi bị spam
chữ ký duy nhất; key có domain riêng theo thuật toán nên không lẫn chéo.

**MMR persistence:** định dạng v1 (`AURMMR1`) gồm magic, version, đếm
leaf, leaf hashes của hai MMR (UTXO + spent), peaks, và SHA3-256 checksum
cuối; load replay toàn bộ leaf và đối chiếu peaks tính lại (phát hiện
hỏng cả khi checksum đúng tình cờ). Lưu atomic qua `<path>.tmp` → xoay
`<path>` thành `<path>.bak` → đổi tmp thành chính; load thử chính rồi
`.bak`, bỏ qua `.tmp` sót lại sau crash. `NodeContext` duy trì accumulator
ngoài consensus: khởi tạo từ persisted (chỉ nhận nếu tập leaf khớp UTXO
hiện tại) hoặc rebuild; append tăng dần khi block nối tiếp tip, rebuild
khi reorg/side-branch; lưu khi `snapshot_tip`. RPC `GET /mmrroot` công bố
root/counts với nhãn `informational-not-consensus`. Test: roundtrip,
checksum/truncate/magic hỏng, `.tmp` bị bỏ qua, `.bak` fallback, và
NodeContext qua restart giữ nguyên root.

**Benchmark (Windows, `.tmp/bench_f52.cpp`, cùng workload):**
- Compact block 64 tx ML-DSA: full **344.195B** → compact **835B (0,24%)**
  khi mempool đích đã có tx; reconstruct 200 lần 99ms. (Mempool lạnh thì
  các tx thiếu được xin bổ sung theo index — tổng tải tiệm cận full block
  cộng một round-trip, không tệ hơn ngoài chi phí đó.)
- Merkle 1000 tx ×200: cặp hàm cũ 968ms → checked một lượt 490ms (**~2,0×**).
- Cache/parallel như F52 (verify lặp ~5×, validate 64tx ~2.9× cặp gần nhất).
- Accumulator append 100k: ~7–8µs/op; proof gen+verify ~68–73µs/proof tại n=100k.

Unit **2516 checks PASS**; integration smoke PASS (`1b4dd567…`); compact sync
sống PASS (digest khớp). Linux CI đợt F53: **run 48596994527 SUCCESS cả hai job** (release 4m25s,
fuzz-tsan 5m02s gồm ASan/UBSan + fuzz + TSan trên code song song mới)
— https://github.com/nguyennhuthiet27032007-ctrl/aurelia/actions/runs/48596994527


### F54: transaction relay, mempool consistency, MMR spent-state completion

**Transaction relay (inventory pull):** trên mỗi kết nối sync với peer v6+
(sau khi đồng bộ block), node xin inventory mempool của peer (`kInv` rỗng),
yêu cầu đúng các tx chưa có (`kGetData`, tối đa 256 lần thử/sync, hạn
20s, theo batch 64), và nạp qua `accept_transaction` như mọi tx khác —
tx chưa hợp lệ tại tip hiện tại (thiếu UTXO do chưa đồng bộ xong) bị bỏ
qua vô hại và sẽ được announce lại ở vòng sync sau, phân biệt rõ "chưa
biết/chưa đủ trạng thái" với "không hợp lệ". Server-side `handle_peer`
cũng xử lý `kInv` từ peer (xin các tx thiếu, giới hạn 512/connection) và
`kGetData` (trả đúng một response/tx theo thứ tự yêu cầu). Đếm chống lạm
dụng: inventory/getdata sai định dạng trừ peer-score như tx hỏng; payload
có trần 2000 mục; mempool có trần 10000 tx / 256MiB từ trước.
Kiểm chứng sống hai node: node B sync từ A và log `mempool pull: 1 new
transactions` với tx do `txbroadcast` gửi vào A trước đó — mempool hai
node hội tụ qua các vòng dial 15s, không cần cơ chế push-registry mới
không khớp mô hình kết nối của Aurelia.

**Compact reconstruction theo độ ấm mempool** (64 tx ML-DSA, full block
344.195B): ấm 0% → wire 345.027B (**+0,2%** overhead, gồm cả các tx xin bổ
sung); ấm 50% → 172.931B (**−49,8%**); ấm 100% → 835B (**−99,8%**).
Counters vận hành qua RPC `GET /relaystats` (attempts/success/fallbacks/
missing/inv_pulled/mempool size).

**Mempool reorg-restore:** khi tip chuyển sang branch không chứa tip cũ,
các tx của branch bị ngắt được nạp lại vào mempool theo thứ tự cũ→mới qua
`accept_transaction` (tự lọc trùng đột/không còn hợp lệ). Test cả hai
trường hợp: fork không xung đột → tx trở lại mempool; fork xung đột
(chi cùng UTXO) → tx không trở lại.

**MMR spent-state correctness (định nghĩa lại):** UTXO leaf gắn toàn bộ
coin (membership = coin chính xác đó tồn tại trong tập unspent theo đúng
thứ tự append); spent leaf gắn outpoint (membership = outpoint đã bị tiêu
thụ trong lịch sử đã theo dõi); MMR không chứng minh non-membership.
`spent_complete` phân biệt lịch sử đầy đủ từ genesis với lịch sử bị cắt
bởi prune horizon và được persist cùng file. Khi mất file `.mmr`,
NodeContext rebuild spent từ canonical chain đi qua storage bodies tới
genesis (differential test: spent set sau rebuild khớp tập input đã chi
tiêu của chain chuẩn từng outpoint; outpoint chưa chi tiêu không có proof).
Trước F54 đường rebuild này để trống spent — nay đã lấp kín cho chuỗi
chưa prune; sau prune chỉ rebuild được phần còn giữ lại và cờ
`spent_complete=false` nói rõ điều đó ở RPC `/mmrroot`.

**Storage lifecycle:** file v1 = 64B×(số leaf) + peaks + checksum
(đo 110.000 leaf → 7,04MB; save 60ms; load replay 1,13s tại 100k leaf —
chi phí khởi động tuyến tính theo số UTXO, là đánh đổi đã ghi rõ).
Xoay vòng: giữ tối đa 2 thế hệ (chính + `.bak`), `.tmp` dở dang bị bỏ qua,
hỏng checksum/peaks thì fallback `.bak` rồi mới rebuild từ chain.

**Block processing:** validate_block chuyển hẳn sang read-through overlay
(không chép UTXO set ở cả phase C), materialize post-view chỉ khi caller
xin; ChainState có fast-path cho block nối tiếp tip (validate trên overlay
của tip_utxo_, áp dụng trực tiếp sau khi hợp lệ — thất bại không chạm
trạng thái). Đo trên tập 100.000 UTXO: validate 1 spend tx từ
**30,96ms/block → 0,16ms/block** ở đường không-không-post-view; đường
reorg giữ nguyên cơ chế chép như cũ. Thứ tự lỗi và ngữ nghĩa không đổi
(toàn bộ suite PASS, 3286 checks).

Unit sau F54: **3286 checks / 0 failures**; ctest Release PASS; integration
smoke PASS (`48f6c957…`). Linux CI đợt F54: **run 48602385299 SUCCESS cả hai job**
(release 4m35s, fuzz-tsan 5m35s gồm ASan/UBSan + fuzz + TSan)
— https://github.com/nguyennhuthiet27032007-ctrl/aurelia/actions/runs/48602385299


### F55: authenticated state — SMT hai chiều, snapshot manifest, MMR bulk-load

**Sparse Merkle Tree prototype** (`src/coins/sparse_merkle.*`, ngoài consensus):
khóa = SHA3-256(outpoint), leaf value bọc toàn bộ coin → cùng một root chứng
minh được membership (coin tồn tại đúng giá trị) và non-membership (outpoint
vắng mặt), điều MMR không làm được. Proof gồm 256 sibling nhưng wire nén
bitmap chỉ gửi sibling khác empty-hash mặc định (đo trung bình ~1,1KB tại
30k leaf); witness cũ bị root mới từ chối, `update_witness` lăn witness về
phía trước bằng sibling mới rồi vẫn verify lại. Journal rollback theo
checkpoint; rebuild từ CoinsView; persistence leaves-only có checksum +
root đối chiếu khi load. Property/differential test: chuỗi thao tác giả
ngẫu nhiên xác định (200 bước add/spend) đối chiếu liên tục với CoinsView
chuẩn, tamper leaf/sibling đều bị từ chối, rollback khôi phục đúng root.

**Snapshot manifest** (`src/node/snapshot_manifest.*`): text record version,
network, chain_id, height, block_hash, smt_root, mmr_root, counts + checksum
SHA3-256; ghi atomic kèm `.bak` cùng `snapshot_tip`. `verify_snapshot_manifest`
đối chiếu mọi trường với trạng thái sống (checksum chỉ chống hỏng dữ liệu —
đối chiếu root mới là phần xác thực mật mã). Test: sửa height + sửa cả
checksum vẫn bị verify bắt theo trường height; SMT được nhận nuôi sau restart.

**MMR bulk-load:** deserialize/rebuild/truncate đi qua bulk-build O(n)
(segment pairing + unordered_map nodes/index) thay vì replay append lẻ.
Load 110k leaf: 1126ms → **729ms**; append 7,5µs → **4,8µs/op**; proof
99µs→~30µs/proof (cùng đợt tối ưu combine bằng stack-buffer không cấp phát).

**SMT trong NodeContext:** duy trì tăng dần cùng MMR (rebuild khi tip lệch
dạng), `smt_root()` + proof qua accessor, RPC `/mmrroot` thêm `smt_root`.
Đặt ngoài consensus như MMR. Đánh đổi đã đo (Debug): SMT insert
**~602µs/op tại 30k leaf** vs MMR ~4,8µs/op tại 100k — SMT đắt hơn ~100 lần
ở update để đổi lấy non-membership; khuyến nghị batch-build/disk-backed
trước khi dùng ở quy mô triệu UTXO (ngoại suy ghi rõ trong
`docs/STATE_ARCHITECTURE_F55.md`, không phải số đo).

Unit sau F55: **3450 checks PASS**; tests mới gồm SMT differential/rollback/
tamper/witness/persistence và snapshot manifest tamper. Linux CI đợt F55:
**run 48608110964 SUCCESS cả hai job** (release 3m36s, fuzz-tsan 6m01s gồm
ASan/UBSan + fuzz + TSan) — https://github.com/nguyennhuthiet27032007-ctrl/aurelia/actions/runs/48608110964


### F56: witness sync, combine/cache optimization, audit pass

**SMT/MMR combine tối ưu:** cả hai combiner chuyển sang
`sha3_512_pieces` dùng thread-local EVP context tái sử dụng (không cấp
phát ctx/Writer mỗi phép băm) và internal-node/leaf-index chuyển sang
unordered_map với khóa nguyên/chuỗi không cấp phát thừa. Cổng đo cùng
binary Debug: MMR append 7,5µs → **4,8µs/op**; MMR proof gen+verify
~68µs → **~30µs/proof** tại 100k; MMR load 110k leaf 1126ms → **729ms**
(bulk-load F55). SMT insert 30k leaf: 1750µs/op (bản đầu, 100k) →
**~602µs/op** sau tối ưu — vẫn đắt hơn MMR ~100×, đúng đánh đổi đã ghi ở
F55; proof gen+verify ~132µs/proof, wire trung bình ~1,1KB.

**Witness sync (kWitnessReq/kWitness):** client gửi SMT key (32B), server
trả root + height + proof đã nén; client verify proof với root trong
chính response và kiểm tra network bằng hello genesis như mọi kết nối
khác. Root neo tin cậy là kiến thức snapshot/manifest của client, không
phải lời nói của peer (ghi rõ trong code). CLI `witness <host> <port>
<txid> <index>` in root/height/present/proof_bytes/verified.
Kiểm chứng sống hai chiều: outpoint vắng mặt → present=false,
verified=true (197B); output của tx thật → present=true, verified=true
(581B).

**Audit tự chủ (toàn repo):** không còn TODO/FIXME trong src (ngoài
vendored); `.at()` chỉ dùng cho invariant nội bộ đã có kiểm tra
initialized; các `stoul` trên dữ liệu mạng đều nằm trong try/catch —
đã siết thêm `/height/` của RPC thành digits-only như explorer;
reinterpret_cast còn lại đều là chuyển đổi view sang chuỗi. Không phát
hiện lỗi bảo mật nghiêm trọng mới; các đường đã rà soát gồm serialization
bounds, AUTH2 challenge, compact/inventory caps, storage checksum/rotation.

Unit sau F56: **3450 checks PASS** (không tăng số lượng vì không có test
hình thức mới ngoài phần witness đi kèm kiểm chứng sống); Release build +
ctest + integration smoke PASS. Linux CI đợt F56: **run 48612216806 SUCCESS
cả hai job** — https://github.com/nguyennhuthiet27032007-ctrl/aurelia/actions/runs/48612216806


### F57: autonomous completion — adversarial hardening, audit, soak regression

**Audit P0/P1 (đã đọc implementation, không chỉ test):**
- Difficulty/retarget: `BigUInt` động theo limb, `mul_small` kiểm tra tràn
  đúng (carry bị chặn bởi thừa số <2^23 sau clamp observed ≤4·span);
  clamp về [min_target, pow_limit] đúng; không phát hiện thao túng difficulty.
- Emission: tích __int128 cho S·h·(2N−h+1) ≈ 2,8e31 ≪ 2^127, subsidy là hiệu
  hai cumulative liên tiếp nên không âm và tổng đúng total_supply.
- MTP: walk có chặn mtp_blocks, không còn O(n²).
- Storage: append/snapshot/prune đều là **một WriteBatch sync duy nhất**
  (block+hash index+tx index+address index+canonical updates+undo+count
  nguyên tử cùng nhau) — crash giữa chừng không tạo trạng thái nửa vời;
  snapshot mang cả bản trước trong cùng batch; prune xoá body+undo và đặt
  prune_through nguyên tử.
- `.at()` trong chainstate chỉ dùng cho invariant tip đã khởi tạo; các
  `stoul` trên dữ liệu mạng đều có try/catch (một đường `/height/` đã siết
  digits-only ở F56).

**Test đối kháng bổ sung:** length-field nói dối trong framing (khớp/khóa
trên), inventory count nói dối + truncated, compact tx_count bị sửa ở wire
offset 212, SMT proof present=true nhưng leaf rỗng, snapshot manifest
version=2 (kể cả khi checksum đúng) đều bị từ chối đúng lớp.

**Soak regression 600s bằng binary release hiện tại:** 1350 vòng push,
268 resync, 3 transfer; tại thời điểm cắt các node đang ở ba nhánh fork
khác nhau (327/355/356 — artefakt đã biết của script khi chưa chạy sang
điểm hội tụ, giống các đợt trước). Epilogue đồng bộ A/B/observer từ node
dài nhất (C) cho kết quả: cả 4 storage cùng **height=356**, cùng tip
`11c465c0…`, cùng UTXO digest `f6a52b9c…` — PASS theo phương pháp epilogue
của các đợt soak trước, trên code F56 (F57 chỉ thêm test/docs ở đợt này).

Fuzz harness (cả libFuzzer trong CI lẫn standalone mutation driver) được mở
rộng sang các parser mới: compact block, inventory, blocktx request/response,
SMT deserialize + proof deserialize, snapshot manifest parse — standalone
driver chạy 200.000 vòng không crash trên dữ liệu ngẫu nhiên.

Unit sau F57: **3475 checks PASS**. Linux CI đợt F57: **run 48619262441 +
48620450521 đều SUCCESS cả hai job** (release/fuzz-tsan gồm ASan/UBSan +
libFuzzer đã mở rộng parser + TSan) — run mới nhất:
https://github.com/nguyennhuthiet27032007-ctrl/aurelia/actions/runs/48620550497


### F58–F60: storage crash-consistency, P2P hardening, testnet readiness

**F58 — Độ bền ghi dữ liệu:**
- Mọi đường ghi LevelDB là một WriteBatch sync duy nhất (đã kiểm chứng ở
  F57): append (block + mọi index + undo + count), snapshot (bản trước +
  bản mới), prune (xoá body/undo + prune_through). Crash-campaign
  fault-injection chạy lại toàn bộ: các điểm crash tại snapshot/prune/
  append và disk-fail mô phỏng đều **PASS** (count/prune_through đúng kỳ
  vọng từng điểm, restart đồng bộ lại và khớp UTXO digest với pusher);
  kill-9 giữa lúc push cũng PASS.
- **Sửa lỗ hổng nhất quán RAM/đĩa:** `accept_block_persist` trước đây đã
  chuyển tip trong bộ nhớ rồi mới ghi đĩa — nếu ghi thất bại, RAM và đĩa
  lệch nhau cho tới restart. Nay khi append thất bại, node rollback tip về
  trước khi accept (`rollback_to_hash` dùng undo record sẵn có) và quên
  các entry chưa persist (`forget_block`), trả lỗi và giữ nguyên trạng
  thái đã commit. Unit test phủ rollback/forget/re-accept.
- Ba file persistence (MMR/SMT/manifest) dùng chung helper ghi bền vững
  `write_file_atomic`: ghi `.tmp` bằng fd trực tiếp, `fsync`/`_commit`,
  xoay `.bak`, rename, fsync thư mục (POSIX). Trong lúc refactor phát hiện
  và sửa hai lỗi thật của bản ghi đầu tiên: `_open` thiếu tham số mode khi
  có `_O_CREAT` (UB trên Windows/MinGW — file tạo ra read-only khiến mọi
  lần ghi sau thất bại) và file `.tmp` sót read-only chặn các lần ghi sau
  (nay tự dọn và thử lại một lần, kèm xoá thuộc tính read-only khi xoay vòng).

**F59 — P2P:** script soak nay đánh giá hội tụ bằng epilogue (đồng bộ mọi
node từ node cao nhất rồi mới so digest, ghi thời gian hội tụ và trạng thái
thô trước epilogue) thay vì so digest tại khoảnh khắc cắt fork; bản script
đã vào repo tại `scripts/soak3miners.py`. Server giới hạn tổng số response
`kGetData` mỗi kết nối (10.000) để peer đã xác thực không thể dùng node làm
máy phát băng thông không giới hạn.

**F60 — Accumulator/snapshot/release:** reload MMR/SMT sau crash giữa
chuỗi snapshot được kiểm chứng qua các test corrupt/truncate/xoá file ở
F57–F58 (adopt chỉ khi khớp tập, nếu không rebuild; spent completeness báo
thật). Thêm `docs/TESTNET_OPERATOR_GUIDE.md` (khởi tạo, seed, RPC health,
sao lưu/phục hồi, nâng cấp, xử lý sự cố — mọi thao tác đã diễn tập trên
mạng riêng cục bộ) và `scripts/make_release_linux.sh` (đối xứng bản Windows,
kèm SHA256SUMS và tuỳ chọn ký GPG).

Unit sau đợt này: **3503 checks PASS**. Linux CI đợt F58–F60: **run 48676440085
SUCCESS cả hai job** — https://github.com/nguyennhuthiet27032007-ctrl/aurelia/actions/runs/48676440085
**Soak regression 900s (script epilogue mới):** 1981 vòng push, 395 resync,
2 transfer (miner thường xuyên thiếu spendable trên fork cục bộ — hành vi
script đã biết), 13 chaos kill/restart B theo lịch script; tại deadline
ba node ở 434/440/459 rồi epilogue trong script tự đồng bộ từ node cao
nhất và hội tụ trong ~8 giây: cả bốn storage cùng height 459, cùng tip,
cùng digest `36dc5a01…`, `digests_equal=True` ngay trong script (không còn
cần epilogue thủ công như các đợt trước).

**Diễn tập Public Testnet riêng hai node (--network testnet, tham số đề xuất):**
ví mặc định tạo khóa ML-DSA (xem lỗi dưới), đào 120 khối, gửi 9000 đơn vị
thành công, node B đồng bộ qua seed và khớp UTXO digest với A; lệnh
`witness` cho output của tx thật trả present=true/verified=true (709B).
Trong lúc diễn tập phát hiện và đã sửa lỗi thật: ví mặc định trước đây
tạo khóa Ed25519-legacy ngay cả trên mạng cấm legacy (testnet/mainnet
params) khiến coin không chi tiêu được — nay thuật toán mặc định theo
`params.allow_legacy_signatures` (cả `wallet new/newenc` lẫn miner nội bộ
của `push`).


### F61: rà soát bảo mật để chuẩn bị audit + Release Candidate

**Sửa trong đợt rà soát này (đều có test đi kèm):**
- Wallet load kiểm tra **đúng cỡ khóa công khai theo thuật toán** (trước đây
  file ví bị cắt ngắn khóa công khai vẫn load được và chỉ fail lặng ở bước
  ký); test cắt ngắn pubkey ML-DSA trong file bị từ chối tại load.
- `peer_trust_check` và `node_identity_load_or_create` thêm mutex: trước đó
  nhiều luồng handshake có thể ghi trust file xen kẽ (hỏng dòng pin) hoặc
  cùng tạo identity khác nhau trên một node (mỗi thread ký bằng một khóa
  khác khóa được persist).
- RPC `/height/` siết digits-only như explorer (đã làm ở F56, giữ nguyên).

**Đã rà và không phát hiện lỗi mới:** ML-DSA/SLH-DSA wrapper kiểm tra cỡ
khóa/chữ ký chính xác trước khi gọi thư viện; token RPC so sánh hằng số
thời gian sau kiểm tra độ dài; deny-list/trust-file phân tách rõ; các
đường parse mạng đều có trần kích thước (đã fuzz ở F57).

**Release Candidate (unsigned — chưa có khóa GPG của chủ sở hữu):**
Windows `aurelia.exe` SHA256 `9ca1df9d…` (kèm `libsodium.dll`), Linux
`aurelia` (artifact CI) SHA256 `6bd9d9b0…` — chi tiết + dependency manifest
+ cách build lại ở `docs/RELEASE_CANDIDATE_F61.md`. Thêm
`scripts/make_release_linux.sh`, `ops/seed-node.env.example`,
`ops/monitoring.md`. Unit sau F61: **3508 checks PASS**. Linux CI đợt F61: **run 48679105196 SUCCESS
cả hai job** — https://github.com/nguyennhuthiet27032007-ctrl/aurelia/actions/runs/48679105196
