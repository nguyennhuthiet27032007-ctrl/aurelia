# AURELIA (AER) — Kết quả hoàn thiện (C++, chuẩn ngành, tự đứng một mình)

Ngày chốt: 2026-12-08 (phiên làm việc này). Toàn bộ kiểm chứng bằng chạy thật trên máy này.

## Đã đạt chuẩn — bằng chứng chạy được
1. **Ed25519 thuần C++ đạt RFC 8032 từng byte** (`src/ed25519.h` + `sha512.h`)
   - SHA-512("abc") đúng vector chuẩn.
   - RFC 8032 TEST 1: public key + chữ ký khớp từng byte; verify OK; sửa 1 bit trong chữ ký bị phát hiện.
2. **Ví C++ thật** (`src/wallet.h`): tạo ví từ seed 32 byte, địa chỉ `AER...` (base58 + checksum),
   ký giao dịch chuyển tiền, ledger kiểm số dư + nonce chống replay.
   - Test: chuyển tiền tốt; replay bị chặn; ký giả bị chặn; sửa số tiền bị chặn; thiếu tiền bị chặn; bảo toàn tổng.
3. **Node C++ độc lập tự đứng** (`src/aurelia_node.exe`, 2,0 MB)
   - Genesis riêng, không phụ thuộc Ethereum/Solana/server nào.
   - Thuật toán: tổng cung 10 tỷ, premine 0, thưởng 100 AER/block (miner 95% + treasury 5%),
     giảm nửa thưởng mỗi 50 triệu block (~951 năm), retarget độ khó (ít thợ giảm nhanh / sàn, đông thợ tăng chậm),
     chia thưởng theo share, checkpoint mỗi 1000 block, chặn reorg sâu >100.
   - `test`: ALL TESTS PASS. `demo 5000`: issued 25.000 AER, treasury đúng 1.250 AER (5%), validate 0 lỗi.
4. **Python lab đồng bộ** (`src/aurelia`, `tests/`): consensus/chain/wallet/ledger/bootstrap — tất cả PASS.
   Lỗ hổng bị phá và đã vá trong quá trình làm: cộng khống số dư (nay validate replay bắt được),
   replay giao dịch (nay chặn bằng nonce), giả mạo chữ ký ở cả Python lẫn C++.

## Mô hình hoạt động (đúng như Bitcoin)
- Không server trung tâm: mỗi node tự giữ bản sao blockchain + UTXO/số dư, tự kiểm chứng block/giao dịch theo luật chung.
- Ví không chứa coin: ví chỉ giữ khóa riêng (ký cục bộ), số dư nằm trên sổ cái chung của mạng lưới.
- Seed là gốc khôi phục: mất seed = mất ví; lộ seed = mất tiền. (Bản lab dùng seed hex 32 byte làm bí mật khôi phục;
  bản production cần BIP39 wordlist 2048 từ + vòng lặp dẫn xuất HD đầy đủ — đã ghi rõ giới hạn, không giấu.)

## Chưa đạt (nói thẳng, không tô hồng)
- P2P TCP đã chạy thật giữa 2 node trên cùng máy (2026-12-08): A đào 20 block thật (độ khó 100.000), B nhận đủ 20 block, tip hash khớp `0000791590c5c992...`, validate 0 lỗi cả 2 phía. Chưa kiểm chứng qua Internet/NAT; chưa có ví ứng dụng cho người dùng cuối.
- Chưa mainnet công khai, chưa niêm yết, chưa có giá thật. Doanh thu $0.
- Ed25519 tự viết KHÔNG phải constant-time — chỉ dùng lab; production phải dùng thư viện đã kiểm toán (libsodium/OpenSSL).
- Lớp trường 51-bit tự viết đã đúng test vector nhưng cần audit độc lập trước khi giữ tiền thật.

## Cách chạy lại mọi thứ (sau khi giải nén gói này)
- Vào thư mục `node-cpp\`, build bằng MinGW g++ (xem README.md):
  `g++ -O2 -std=gnu++14 -pthread -o aurelia_node.exe main.cpp`
- Kiểm chứng: `aurelia_node.exe test` / `demo 5000`
- Đào thử + đồng bộ 2 node: chạy `p2p_node.exe` theo hướng dẫn trong README.md
