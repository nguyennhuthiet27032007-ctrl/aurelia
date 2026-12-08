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
4. **Mô-đun đồng bộ bằng Python (bản tham chiếu lỗi thời, đã loại khỏi gói phát hành)** — phần mềm chính thức hiện nay là C++ trong `src/` kèm ví trình duyệt trong `assets/js/`; cả hai đã đối chiếu số dư với node.
   Lỗ hổng bị phá và đã vá trong quá trình làm: cộng khống số dư (nay validate replay bắt được),
   replay giao dịch (nay chặn bằng nonce), giả mạo chữ ký.

## Mô hình hoạt động (đúng như Bitcoin)
- Không server trung tâm: mỗi node tự giữ bản sao blockchain + UTXO/số dư, tự kiểm chứng block/giao dịch theo luật chung.
- Ví không chứa coin: ví chỉ giữ khóa riêng (ký cục bộ), số dư nằm trên sổ cái chung của mạng lưới.
- Cụm từ khôi phục BIP39 24 từ là gốc khôi phục chính thức: mất cụm từ = mất ví; lộ cụm từ = mất quyền kiểm soát ví. Ví cũ dạng seed hex vẫn đọc được để tương thích, nhưng đường chính thức là BIP39.

## Chưa đạt (nói thẳng, không tô hồng)
- P2P TCP đã chạy thật giữa 2 node trên cùng máy (2026-12-08) với bắt tay ký Ed25519 hai chiều: A đào và trả vào ví BIP39 thật, B xác thực và đồng bộ khớp tip, validate 0 lỗi cả 2 phía; peer không có chữ ký và chữ ký giả bị từ chối trước khi gửi dữ liệu. Chưa có bằng chứng đồng bộ qua Internet/NAT giữa hai máy độc lập.
- AER chưa có sàn niêm yết hay giá thị trường. Doanh thu $0.
- Đường ký chính thức dùng libsodium (audited, constant-time). File Ed25519 tự viết cũ chỉ giữ làm tham chiếu, không nằm trên đường ký.
- Code chuỗi chính vẫn cần audit độc lập trước khi được coi là đủ độ tin cậy cho số tiền lớn.

## Cách chạy lại mọi thứ (sau khi giải nén gói này)
- Vào thư mục `node-cpp\`, build bằng MinGW g++ (xem README.md):
  `g++ -O2 -std=gnu++14 -pthread -o aurelia_node.exe main.cpp`
- Kiểm chứng: `aurelia_node.exe test` / `demo 5000`
- Đào thử + đồng bộ 2 node: chạy `p2p_node.exe` theo hướng dẫn trong README.md
