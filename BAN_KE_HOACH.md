Đúng, bản trước mới là bản tổng quan, chưa đạt yêu cầu A–Z. Tôi sẽ viết lại thành **kế hoạch phát triển Aurelia đầy đủ từ nghiên cứu, thiết kế giao thức, viết mã nguồn, bảo mật lượng tử, kinh tế, mining, testnet đến mainnet và vận hành lâu dài**.

Tôi cũng sẽ phân biệt rõ:

- Những gì đã xác định: C++20, Layer 1 độc lập, PoW, UTXO, tổng cung 50 triệu AUR, không premine.
- Những gì cần nghiên cứu và kiểm chứng trước khi khóa: SHA3-512, ML-DSA-65, block size, difficulty adjustment và các tham số đồng thuận khác.

# AURELIA

## KẾ HOẠCH PHÁT TRIỂN BLOCKCHAIN LAYER 1 TỪ A–Z

**Phiên bản kế hoạch: 1.0**

**Định hướng:** Independent Layer 1 – Proof of Work – UTXO – Post-Quantum Cryptography – C++20.

---

# PHẦN 1. TẦM NHÌN VÀ MỤC TIÊU DỰ ÁN

## 1.1. Tổng quan

Aurelia là dự án blockchain Layer 1 độc lập, xây dựng một mạng lưới tiền mã hóa phi tập trung, có khả năng vận hành mà không cần phụ thuộc vào máy chủ trung tâm hoặc một tổ chức duy nhất.

Aurelia không phải token phát hành trên Ethereum, BNB Chain hoặc blockchain có sẵn. Dự án phải tự xây dựng:

- Blockchain và hệ thống lưu trữ.
- Cơ chế đồng thuận Proof of Work.
- Thuật toán khai thác block.
- Mô hình giao dịch UTXO.
- Cơ chế phát hành coin.
- Mạng lưới P2P.
- Node và miner.
- Wallet.
- RPC.
- Blockchain Explorer.
- Hệ thống bảo mật và nâng cấp giao thức.

Điểm định hướng khác biệt của Aurelia là thiết kế khả năng chống lại các mối đe dọa từ máy tính lượng tử ngay từ giai đoạn đầu.

## 1.2. Các nguyên tắc không được vi phạm

1. Không premine.
2. Không founder allocation.
3. Không có hidden minting.
4. Không có admin key có quyền tùy ý tạo hoặc tịch thu coin.
5. Không phụ thuộc máy chủ trung tâm để xác định blockchain hợp lệ.
6. Không cho phép một cá nhân tùy ý thay đổi lịch phát hành.
7. Mã nguồn và giao thức phải được công khai.
8. Mọi node phải có khả năng tự xác minh giao dịch và block.
9. Không tự phát triển thuật toán mật mã.
10. Không phát hành mainnet trước khi hoàn thành kiểm thử và đánh giá bảo mật độc lập.

## 1.3. Thông số kinh tế ban đầu

| Thông số           | Mục tiêu            |
| ------------------ | ------------------- |
| Tên                | Aurelia             |
| Ticker             | AUR, tạm thời       |
| Loại               | Independent Layer 1 |
| Consensus          | Proof of Work       |
| Transaction model  | UTXO                |
| Tổng cung          | 50.000.000 AUR      |
| Độ chính xác       | 8 chữ số thập phân  |
| Block interval     | 600 giây            |
| Premine            | 0                   |
| Founder allocation | 0                   |
| Phát hành          | Block reward        |
| Phí giao dịch      | Trả cho miner       |

Tên, ticker và các thông số chưa được kiểm chứng pháp lý hoặc kỹ thuật phải được xem là thông số dự kiến, không phải cam kết mainnet.

---

# PHẦN 2. NGHIÊN CỨU TRƯỚC KHI PHÁT TRIỂN

## 2.1. Nghiên cứu các blockchain tham khảo

Không sao chép nguyên bản một blockchain. Cần nghiên cứu từng hệ thống để lựa chọn thiết kế phù hợp.

### Bitcoin Core

Nghiên cứu:

- Kiến trúc node.
- UTXO.
- Block validation.
- Chainwork.
- Proof of Work.
- Mempool.
- P2P.
- Mining.
- Reorganization.
- Wallet.
- RPC.

Mục tiêu: học cách tổ chức một blockchain PoW có khả năng vận hành lâu dài.

### Litecoin

Nghiên cứu:

- Thay đổi thông số PoW.
- Difficulty adjustment.
- Cơ chế phát hành.
- Khả năng tương thích hệ sinh thái Bitcoin.

### Monero

Nghiên cứu:

- Cách thiết kế quyền riêng tư.
- Các vấn đề liên quan đến chữ ký và dữ liệu giao dịch.
- Đánh đổi giữa quyền riêng tư, khả năng xác minh và hiệu năng.

Không nhất thiết đưa các cơ chế quyền riêng tư phức tạp vào phiên bản đầu tiên.

### Các blockchain hậu lượng tử

Nghiên cứu:

- Cách sử dụng chữ ký hậu lượng tử.
- Kích thước giao dịch.
- Khả năng tích hợp vào UTXO.
- Chi phí xác minh.
- Cách chuyển đổi tài sản khi thay thuật toán.

## 2.2. Nghiên cứu tiêu chuẩn mật mã

Các tài liệu phải đọc:

- NIST FIPS 203: ML-KEM.
- NIST FIPS 204: ML-DSA.
- NIST FIPS 205: SLH-DSA.
- NIST PQC project.
- Tài liệu liboqs.
- Tài liệu OpenSSL về thuật toán hậu lượng tử nếu được hỗ trợ.

Phải phân biệt:

- ML-KEM dùng để thiết lập khóa phiên.
- ML-DSA dùng để ký và xác minh giao dịch.
- SLH-DSA là lựa chọn chữ ký dựa trên hash.

Không sử dụng ML-KEM để thay thế chữ ký giao dịch.

## 2.3. Nghiên cứu kinh tế blockchain

Phải đánh giá:

- Miner thu nhập từ đâu?
- Phần thưởng giảm ảnh hưởng thế nào đến hashrate?
- Phí giao dịch có đủ hấp dẫn miner không?
- Khi giá coin giảm, miner có tiếp tục hoạt động không?
- Khi hashrate tăng đột biến, difficulty có điều chỉnh an toàn không?
- Khi hashrate giảm mạnh, mạng có bị đóng băng không?
- Chi phí vận hành full node là bao nhiêu?
- Dung lượng blockchain tăng bao nhiêu mỗi năm?

Kết quả nghiên cứu phải được lưu trong `doc/research/`.

---

# PHẦN 3. KIẾN TRÚC MÃ NGUỒN

## 3.1. Ngôn ngữ và công cụ

| Thành phần          | Công nghệ                                  |
| ------------------- | ------------------------------------------ |
| Ngôn ngữ chính      | C++20                                      |
| Build               | CMake                                      |
| Compiler            | GCC, Clang, MSVC                           |
| Database            | RocksDB                                    |
| Network             | Boost.Asio hoặc thư viện đã đánh giá       |
| Chữ ký cổ điển      | Không bắt buộc trong phiên bản PQ đầu tiên |
| Chữ ký PQ           | ML-DSA-65                                  |
| Chữ ký bổ sung      | SLH-DSA                                    |
| Hash                | SHA3-512, chờ đánh giá PoW                 |
| Test                | GoogleTest                                 |
| Fuzzing             | LibFuzzer                                  |
| Static analysis     | Clang-Tidy                                 |
| Memory safety       | ASan, UBSan                                |
| Concurrency testing | TSan                                       |
| CI/CD               | GitHub Actions                             |

Không tự viết thuật toán SHA3, ML-DSA, SLH-DSA hoặc các primitive mật mã.

## 3.2. Nguyên tắc tổ chức

Aurelia sử dụng một repository C++ thống nhất, tổ chức theo subsystem, tham khảo cách Bitcoin Core chia mã nguồn.

Không cần tạo một dự án con cho mỗi chức năng nhỏ.

Một subsystem có thể chứa nhiều file `.h`, `.cpp` và test tương ứng.

## 3.3. Cấu trúc thư mục mục tiêu

```
aurelia/
│
├── CMakeLists.txt
├── CMakePresets.json
├── CMakeUserPresets.json.example
├── README.md
├── LICENSE
├── SECURITY.md
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
├── .gitignore
│
├── src/
│   ├── CMakeLists.txt
│   ├── main.cpp
│   ├── init.cpp
│   ├── init.h
│   │
│   ├── primitives/
│   │   ├── block.h
│   │   ├── block.cpp
│   │   ├── transaction.h
│   │   ├── transaction.cpp
│   │   ├── transaction_id.h
│   │   ├── outpoint.h
│   │   └── merkle.cpp
│   │
│   ├── consensus/
│   │   ├── consensus.h
│   │   ├── params.h
│   │   ├── validation.h
│   │   ├── validation.cpp
│   │   ├── pow.h
│   │   ├── pow.cpp
│   │   ├── difficulty.h
│   │   ├── difficulty.cpp
│   │   ├── subsidy.h
│   │   ├── subsidy.cpp
│   │   ├── chainwork.h
│   │   └── chainwork.cpp
│   │
│   ├── crypto/
│   │   ├── hash.h
│   │   ├── hash.cpp
│   │   ├── signature.h
│   │   ├── signature.cpp
│   │   ├── pq_signature.h
│   │   ├── pq_signature.cpp
│   │   ├── key.h
│   │   └── key.cpp
│   │
│   ├── kernel/
│   │   ├── chain.h
│   │   ├── chain.cpp
│   │   ├── chainstate.h
│   │   ├── chainstate.cpp
│   │   ├── blockmanager.h
│   │   └── blockmanager.cpp
│   │
│   ├── coins/
│   │   ├── coins.h
│   │   ├── coins.cpp
│   │   ├── coins_view.h
│   │   └── coins_view.cpp
│   │
│   ├── script/
│   │   ├── script.h
│   │   ├── script.cpp
│   │   ├── interpreter.h
│   │   └── interpreter.cpp
│   │
│   ├── mempool/
│   │   ├── txmempool.h
│   │   └── txmempool.cpp
│   │
│   ├── policy/
│   │   ├── policy.h
│   │   ├── fees.h
│   │   └── fees.cpp
│   │
│   ├── mining/
│   │   ├── miner.h
│   │   ├── miner.cpp
│   │   ├── mining_job.h
│   │   └── mining_job.cpp
│   │
│   ├── net/
│   │   ├── net.h
│   │   ├── net.cpp
│   │   ├── net_processing.h
│   │   ├── net_processing.cpp
│   │   ├── protocol.h
│   │   └── protocol.cpp
│   │
│   ├── node/
│   │   ├── context.h
│   │   ├── context.cpp
│   │   ├── blockstorage.h
│   │   └── blockstorage.cpp
│   │
│   ├── wallet/
│   ├── rpc/
│   ├── interfaces/
│   ├── util/
│   ├── logging/
│   └── cli/
│
├── test/
│   ├── consensus/
│   ├── primitives/
│   ├── crypto/
│   ├── validation/
│   ├── network/
│   ├── wallet/
│   ├── functional/
│   └── test_main.cpp
│
├── fuzz/
├── benchmarks/
├── doc/
│   ├── architecture/
│   ├── consensus/
│   ├── economics/
│   ├── post-quantum/
│   ├── protocol/
│   └── security/
│
├── contrib/
├── depends/
└── testdata/
```

Đây là cấu trúc mục tiêu. Không tạo file rỗng chỉ để lấp đầy cây thư mục.

## 3.4. Quy tắc phụ thuộc module

- `primitives` không phụ thuộc vào `node`.
- `consensus` không phụ thuộc vào `wallet`, `RPC` hoặc `Explorer`.
- `crypto` không được chứa logic kinh tế.
- `kernel` quản lý trạng thái blockchain.
- `coins` quản lý UTXO.
- `mempool` không được quyết định luật đồng thuận.
- `policy` chứa chính sách relay và phí, không phải luật xác thực block.
- `wallet` sử dụng giao diện ký và xác minh, không được tự thay đổi consensus.
- `RPC` chỉ cung cấp giao diện truy cập.
- `node` kết nối các subsystem thành ứng dụng hoàn chỉnh.

## 3.5. Quy chuẩn C++

Bắt buộc:

- RAII.
- Smart pointers khi phù hợp.
- Không quản lý bộ nhớ thủ công nếu không có lý do rõ ràng.
- Không dùng `reinterpret_cast` tùy tiện trên dữ liệu mạng.
- Kiểm tra tràn số.
- Serialization phải xác định chính xác byte order.
- Không sử dụng `float` hoặc `double` trong consensus.
- Xử lý lỗi bằng cơ chế nhất quán.
- Không để exception vượt qua ranh giới xử lý mạng mà không được kiểm soát.
- Không dùng undefined behavior.
- Không tự tạo crypto primitive.

---

# PHẦN 4. THIẾT KẾ BLOCKCHAIN CORE

## 4.1. Block structure

Block phải chứa:

- Block version.
- Previous block hash.
- Merkle root.
- Timestamp.
- Difficulty target.
- Nonce.
- Transaction count.
- Transaction data.

Phải định nghĩa:

- Kích thước từng trường.
- Byte order.
- Serialization.
- Hashing preimage.
- Cách kiểm tra Merkle root.
- Quy tắc phiên bản block.

Không sử dụng serialization phụ thuộc compiler hoặc cấu trúc bộ nhớ C++.

## 4.2. Transaction structure

Giao dịch phải có:

- Transaction version.
- Chain ID.
- Input list.
- Output list.
- Lock time.
- Signature data.
- Signature algorithm ID.

Cần tách phần dữ liệu được ký khỏi phần dữ liệu witness hoặc chữ ký để có thể xác định transaction ID và xử lý chữ ký nhất quán.

Phải xác định chính xác:

- Hash algorithm.
- Sighash preimage.
- Serialization.
- Domain separation.
- SIGHASH semantics.
- Replay protection.
- Quy tắc xác minh.

## 4.3. UTXO

Mỗi UTXO cần lưu:

- Transaction ID.
- Output index.
- Giá trị.
- Locking condition.
- Địa chỉ hoặc public-key commitment.
- Thông tin cần thiết để xác minh quyền chi tiêu.

Quy tắc:

- Không được chi tiêu hai lần.
- Input phải trỏ tới UTXO tồn tại.
- Tổng input phải lớn hơn hoặc bằng tổng output.
- Phần chênh lệch được tính thành phí.
- Coinbase phải tuân thủ maturity.
- Không được tạo thêm coin ngoài quy tắc phát hành.

## 4.4. Chainstate

Node phải có khả năng:

- Tải block.
- Xác minh block.
- Cập nhật UTXO.
- Lưu trạng thái.
- Khôi phục trạng thái sau crash.
- Xử lý reorganization.
- Chọn chain có cumulative work hợp lệ cao nhất.

Không chọn chain chỉ vì nó có nhiều block hơn.

## 4.5. Merkle tree

Đặc tả:

- Cách hash transaction.
- Cách ghép hai node.
- Quy tắc khi số node lẻ.
- Serialization.
- Merkle proof.
- Test vector.

Không được để các cách triển khai khác nhau tạo ra kết quả Merkle khác nhau.

---

# PHẦN 5. THIẾT KẾ ĐỒNG THUẬN PROOF OF WORK

## 5.1. Mục tiêu

PoW phải cho phép mọi node tự kiểm tra block mà không cần tin vào miner hoặc server.

## 5.2. Thuật toán

SHA3-512 là ứng viên nghiên cứu, chưa khóa.

Cần xác định:

- Hash input.
- Block header serialization.
- Hash output.
- Target width.
- Byte order.
- Target decoding.
- Target giới hạn.
- Nonce.
- Extra nonce.
- Hash comparison.
- Invalid target handling.

Nếu dùng hash 512 bit thì phép so sánh target phải được định nghĩa chính xác trên toàn bộ 512 bit.

Không được tự ý lấy một nửa hash rồi dùng như target 256 bit nếu chưa có đặc tả và phân tích bảo mật.

## 5.3. Mining

Miner thực hiện:

1. Lấy block template.
2. Lấy transaction hợp lệ từ mempool.
3. Tạo coinbase.
4. Tạo Merkle root.
5. Tìm nonce.
6. Kiểm tra hash với target.
7. Gửi block tới node.
8. Node độc lập xác minh toàn bộ block.

Miner không có quyền quyết định transaction nào hợp lệ về mặt đồng thuận.

## 5.4. Difficulty adjustment

Phải nghiên cứu và đặc tả một thuật toán điều chỉnh độ khó.

Ứng viên: ASERT.

Phải khóa:

- Anchor block.
- Anchor target.
- Target spacing.
- Half-life.
- Integer fixed-point implementation.
- Rounding.
- Maximum target.
- Minimum và maximum bounds nếu có.
- Quy tắc timestamp.

Không được triển khai ASERT chỉ bằng một công thức floating-point.

## 5.5. Timestamp

Phải xác định:

- Median Time Past.
- Số block dùng để tính MTP.
- Giới hạn timestamp tương lai.
- Hành vi khi đồng hồ node sai.
- Quy tắc timestamp của genesis.

## 5.6. Chainwork

Mỗi block phải đóng góp lượng work được xác định chính xác.

Node lựa chọn chain hợp lệ có tổng chainwork lớn nhất.

Phải có test:

- Hai chain có chiều dài khác nhau.
- Hai chain có chiều dài bằng nhau nhưng work khác nhau.
- Reorganization.
- Chain chứa block không hợp lệ.
- Overflow.

---

# PHẦN 6. THIẾT KẾ CHỐNG MÁY TÍNH LƯỢNG TỬ

Đây là subsystem chiến lược của Aurelia.

## 6.1. Phân tích các mối đe dọa

Máy tính lượng tử có thể đe dọa:

- ECDSA.
- Schnorr trên elliptic curve.
- RSA.
- Một số cơ chế trao đổi khóa cổ điển.
- Các hệ thống chữ ký dựa trên discrete logarithm.

Shor có thể phá vỡ các giả định elliptic curve và RSA khi máy tính lượng tử đủ mạnh và có khả năng sửa lỗi phù hợp.

Grover có thể làm giảm độ phức tạp tìm kiếm của các hàm hash theo mô hình lý tưởng, nhưng không khiến SHA3 tự động mất an toàn.

Cần phân tích riêng:

- Preimage resistance.
- Second-preimage resistance.
- Collision resistance.
- PoW search complexity.
- Hash-based signatures.

## 6.2. Chữ ký chính: ML-DSA-65

Ứng viên chính là ML-DSA-65 theo FIPS 204.

Thông số chuẩn:

- Public key: 1.952 bytes.
- Secret key: 4.032 bytes.
- Signature: 3.309 bytes.

Yêu cầu:

- Dùng thư viện có triển khai được kiểm tra.
- Kiểm tra test vector chuẩn.
- Kiểm tra key generation.
- Kiểm tra signing.
- Kiểm tra verification.
- Kiểm tra lỗi dữ liệu.
- Kiểm tra side-channel.
- Benchmark CPU và bộ nhớ.

## 6.3. Chữ ký bổ sung: SLH-DSA

SLH-DSA theo FIPS 205 là lựa chọn bổ sung.

Lý do:

- Có nền tảng bảo mật dựa trên hash.
- Khác với giả định lattice của ML-DSA.
- Có thể tạo thêm lựa chọn khi đánh giá rủi ro thuật toán.

Không bắt buộc mọi giao dịch phải mang hai chữ ký vì sẽ làm tăng kích thước và chi phí xác minh.

## 6.4. Address format

Địa chỉ phải chứa:

- Network identifier.
- Address version.
- Signature algorithm identifier.
- Public key hash hoặc commitment.
- Checksum.

Ví dụ khái niệm:

`aur1[version][algorithm][public-key-hash][checksum]`

Phải thiết kế từ đầu để thêm thuật toán mới mà không phải thay đổi toàn bộ cấu trúc giao dịch.

## 6.5. Signature verification

Giao dịch phải được ký theo preimage xác định.

Cần có:

- Chain ID.
- Transaction version.
- Input index.
- UTXO amount và locking condition cần thiết.
- Sighash type.
- Domain separation.
- Quy tắc canonical serialization.

Không cho phép một chữ ký được tái sử dụng trên blockchain khác nếu không có chủ đích rõ ràng.

## 6.6. Kháng lượng tử cho kết nối mạng

Có thể nghiên cứu ML-KEM-768 theo FIPS 203 để thiết lập khóa phiên cho kết nối P2P.

Tuy nhiên:

- ML-KEM không phải chữ ký.
- Phải có xác thực peer riêng.
- Phải có cơ chế chống MITM.
- Phải có quy tắc quản lý và thay đổi khóa.
- Không nhầm mã hóa kết nối P2P với bảo mật tài sản UTXO.

## 6.7. Chống rủi ro khóa lượng tử trong tương lai

Ngay từ genesis:

- Không thiết kế địa chỉ chỉ dành cho elliptic curve.
- Không hard-code duy nhất một thuật toán chữ ký.
- Có algorithm registry.
- Có address version.
- Có transaction version.
- Có quy tắc chuyển đổi UTXO.
- Có kế hoạch migration.
- Có quy trình nâng cấp đồng thuận công khai.

## 6.8. Kịch bản khi một thuật toán bị phá

Nếu ML-DSA hoặc thuật toán khác có lỗ hổng nghiêm trọng:

1. Công bố cảnh báo bảo mật.
2. Phân tích mức độ ảnh hưởng.
3. Nghiên cứu thuật toán thay thế.
4. Phát triển phiên bản giao dịch mới.
5. Xây dựng test vector.
6. Phát hành phần mềm nâng cấp.
7. Cho cộng đồng kiểm thử.
8. Kích hoạt theo quy tắc đồng thuận đã công bố.
9. Cho phép người dùng tự chuyển tài sản sang địa chỉ mới.
10. Xử lý UTXO chưa chuyển theo quy tắc đã được công bố từ trước.

Không có cơ chế bí mật cho phép đội phát triển tự ý chuyển coin của người dùng.

---

# PHẦN 7. TOKENOMICS VÀ LỊCH PHÁT HÀNH

## 7.1. Tổng cung

50.000.000 AUR.

Đơn vị nhỏ nhất:

0,00000001 AUR.

Tổng đơn vị nhỏ nhất:

5.000.000.000.000.000.

## 7.2. Mô hình phát hành

Ứng viên: giảm phát hành liên tục thay vì halving.

Đặt:

S = 5.000.000.000.000.000 đơn vị nhỏ nhất.

N = 52.596.000 block.

h = chiều cao block.

Cumulative issuance:

C(h) = floor(S × h × (2N - h + 1) / (N × (N + 1))).

Block reward:

R(h) = C(h) - C(h - 1).

C(0) = 0.

Bắt buộc:

- Dùng integer arithmetic.
- Dùng kiểu số nguyên đủ rộng.
- Kiểm tra overflow.
- Có test vector.
- Xác minh tổng phát hành bằng chính xác S.
- Xác minh block cuối.
- Xác minh genesis không nhận premine.

## 7.3. Transaction fee

Phí giao dịch:

- Được tính theo quy tắc rõ ràng.
- Không tạo thêm coin.
- Được trả cho miner khi block hợp lệ.
- Không cho phép miner tạo coinbase vượt subsidy cộng phí hợp lệ.

## 7.4. Phân tích an ninh kinh tế

Phải mô phỏng:

- Giá coin thấp.
- Giá coin cao.
- Hashrate tăng.
- Hashrate giảm.
- Phần thưởng giảm.
- Phí giao dịch thấp.
- Miner rời mạng.
- Một nhóm miner chiếm tỷ lệ lớn hashrate.

Không được mặc định rằng giới hạn cung 50 triệu tự động làm AUR có giá trị hoặc đảm bảo bảo mật.

---

# PHẦN 8. DATABASE VÀ STORAGE

## 8.1. Database

Ứng viên: RocksDB.

Cần lưu:

- Block data.
- Block index.
- UTXO set.
- Chainstate.
- Undo data phục vụ reorganization.
- Metadata.
- Wallet data nếu lựa chọn kiến trúc tích hợp.

## 8.2. Yêu cầu

- Atomic batch updates.
- Crash recovery.
- Data integrity.
- Database versioning.
- Backup.
- Restore.
- Pruning nếu được thiết kế.
- Snapshot verification nếu được hỗ trợ.

## 8.3. Kiểm thử

- Ngắt điện giả lập.
- Crash khi đang ghi block.
- Database bị lỗi.
- Disk full.
- Phục hồi sau crash.
- Đồng bộ lại từ genesis.
- So sánh UTXO state giữa các node.

---

# PHẦN 9. MẠNG P2P

## 9.1. Peer discovery

Node cần:

- Tìm peer.
- Kết nối peer.
- Ngắt peer.
- Giới hạn kết nối.
- Quản lý peer score.
- Tránh kết nối vòng lặp.
- Tránh Sybil ở mức thiết kế phù hợp.

## 9.2. Network protocol

Phải đặc tả:

- Message header.
- Network magic.
- Protocol version.
- Message type.
- Payload length.
- Checksum.
- Handshake.
- Ping/pong.
- Block announcement.
- Transaction announcement.
- Block request.
- Transaction request.
- Synchronization.

## 9.3. Bảo mật

- Giới hạn payload.
- Giới hạn số lượng message.
- Timeout.
- Rate limiting.
- Kiểm tra dữ liệu trước cấp phát bộ nhớ.
- Chống malformed packets.
- Chống DoS.
- Không tin dữ liệu do peer cung cấp.

## 9.4. Đồng bộ blockchain

Node phải hỗ trợ:

- Initial block download.
- Header synchronization.
- Block synchronization.
- Reorganization.
- Peer switching.
- Phục hồi khi mất kết nối.

---

# PHẦN 10. MINER VÀ HỆ THỐNG KHAI THÁC

## 10.1. Miner

Xây dựng chương trình miner riêng hoặc tích hợp chức năng mining vào node.

Chức năng:

- Lấy block template.
- Lấy transaction.
- Tạo coinbase.
- Tính Merkle root.
- Tìm nonce.
- Kiểm tra target.
- Gửi block.

## 10.2. Hardware support

Giai đoạn đầu:

- CPU mining.

Giai đoạn tiếp:

- GPU mining.
- Benchmark FPGA.
- Đánh giá ASIC.

Không được tuyên bố một thuật toán PoW công bằng hoặc chống ASIC chỉ vì chưa có ASIC tại thời điểm phát triển.

## 10.3. Mining pool

Ngoài phạm vi dự án: Aurelia là một cryptocurrency độc lập theo mô hình
solo mining. Mining pool là dịch vụ bên ngoài do bên thứ ba vận hành trên
giao thức của riêng họ; core chỉ cung cấp block template, tạo coinbase và
kiểm tra target (Phần 10.1). Không phát triển mining pool protocol trong
repository này.

## 10.4. Đo lường

- Hashrate.
- Block interval.
- Stale block rate.
- Miner concentration.
- Mining profitability.
- Difficulty changes.
- Network propagation time.

---

# PHẦN 11. WALLET

## 11.1. Wallet CLI

Xây dựng trước:

- Create wallet.
- Import wallet.
- Backup wallet.
- Restore wallet.
- Get address.
- Get balance.
- Send transaction.
- Sign transaction.
- Verify transaction.

## 11.2. Quản lý khóa

- Secure random generation.
- Mã hóa khóa riêng.
- Password protection.
- Backup.
- Recovery.
- Không ghi khóa riêng vào log.
- Không gửi private key lên RPC.
- Không lưu private key dạng plaintext nếu không có lý do và cảnh báo rõ ràng.

## 11.3. Wallet hậu lượng tử

Phải hỗ trợ:

- ML-DSA key generation.
- Địa chỉ PQ.
- Ký giao dịch.
- Xác minh chữ ký.
- Backup.
- Restore.
- Migration sang thuật toán mới.

## 11.4. Wallet GUI

Ngoài phạm vi dự án: Aurelia chỉ cung cấp wallet CLI. GUI wallet, mobile
wallet và hardware wallet là sản phẩm riêng của bên thứ ba, xây dựng trên
wallet CLI/RPC hiện có nếu có nhu cầu — không phát triển trong repository này.

---

# PHẦN 12. RPC VÀ BLOCKCHAIN EXPLORER

## 12.1. RPC

Các nhóm API:

- Node information.
- Block information.
- Transaction information.
- Wallet.
- UTXO.
- Mining.
- Network.
- Mempool.

RPC phải có:

- Authentication.
- Permission control.
- Input validation.
- Rate limit.
- Không expose private key.
- Không mở RPC nguy hiểm công khai mặc định.

## 12.2. Explorer

Explorer cần hiển thị:

- Block height.
- Block hash.
- Block reward.
- Miner.
- Transaction.
- Transaction fee.
- UTXO.
- Supply.
- Difficulty.
- Hashrate ước tính.
- Network status.

Explorer chỉ là công cụ đọc dữ liệu, không phải nguồn xác định blockchain hợp lệ.

---

# PHẦN 13. KIỂM THỬ VÀ BẢO MẬT

## 13.1. Unit testing

Kiểm thử từng subsystem:

- Hash.
- Serialization.
- Transaction.
- UTXO.
- Block.
- Merkle tree.
- Subsidy.
- Difficulty.
- Signature.
- Chainwork.

## 13.2. Consensus testing

Kiểm tra:

- Block hợp lệ.
- Block không hợp lệ.
- Sai PoW.
- Sai timestamp.
- Sai Merkle root.
- Coinbase sai.
- Tạo coin vượt giới hạn.
- Double spend.
- Signature không hợp lệ.
- Transaction sai serialization.
- Chain có cumulative work thấp hơn.

## 13.3. Fuzzing

Fuzz:

- Network message.
- Block serialization.
- Transaction parser.
- Signature parser.
- Address parser.
- Database recovery.
- Script interpreter nếu có.

## 13.4. Sanitizer

Bắt buộc kiểm tra:

- AddressSanitizer.
- UndefinedBehaviorSanitizer.
- ThreadSanitizer.
- Memory leak.
- Integer overflow.
- Race condition.

## 13.5. Adversarial testing

Mô phỏng:

- Miner gửi block không hợp lệ.
- Peer gửi dữ liệu độc hại.
- Peer chiếm nhiều kết nối.
- Nhiều node chia thành hai mạng.
- Reorganization sâu.
- Miner có hashrate lớn.
- Mạng mất kết nối.
- Database bị hỏng.
- Wallet nhận dữ liệu sai.

## 13.6. Security audit

Trước mainnet:

- Audit consensus.
- Audit crypto integration.
- Audit wallet.
- Audit network.
- Audit database.
- Audit RPC.
- Audit build process.

Kiểm toán phải do bên độc lập thực hiện và công khai phạm vi, kết quả cùng các vấn đề chưa giải quyết.

---

# PHẦN 14. TESTNET

## 14.1. Private testnet

Mục tiêu:

- Chạy nhiều node trên máy local.
- Tạo genesis test.
- Đào block.
- Gửi transaction.
- Kiểm tra UTXO.
- Kiểm tra reorganization.

## 14.2. Public testnet

Cho phép cộng đồng:

- Tải node.
- Chạy node.
- Đào coin test.
- Tạo ví.
- Gửi coin.
- Kiểm tra Explorer.
- Báo lỗi.

## 14.3. Testnet stress test

Mô phỏng:

- Nhiều peer.
- Nhiều giao dịch.
- Block lớn.
- Hashrate thay đổi.
- Node offline.
- Node khởi động lại.
- Chain fork.
- Mất đồng bộ.
- Lỗi mạng.

## 14.4. Tiêu chí kết thúc testnet

- Không còn lỗi consensus nghiêm trọng chưa xử lý.
- Nhiều implementation hoặc nhóm độc lập xác minh test vectors.
- Có thể khôi phục node.
- Có thể đồng bộ từ genesis.
- Miner độc lập hoạt động.
- Wallet hoạt động.
- PQ signature hoạt động.
- Không còn lỗi bảo mật critical/high chưa được xử lý.
- Các tham số mainnet được công bố và kiểm tra độc lập.

---

# PHẦN 15. GENESIS BLOCK VÀ MAINNET

## 15.1. Genesis block

Phải xác định:

- Genesis timestamp.
- Genesis message nếu sử dụng.
- Genesis difficulty.
- Genesis nonce.
- Genesis hash.
- Network magic.
- Chain ID.
- Initial consensus parameters.

Genesis phải được tạo từ quy trình tái lập được, có công bố dữ liệu đầu vào và kết quả.

Không có premine.

## 15.2. Mainnet launch

Trước khi khởi chạy:

- Công bố mã nguồn.
- Công bố release binaries.
- Công bố hash của binaries.
- Công bố build instructions.
- Công bố consensus specification.
- Công bố genesis parameters.
- Công bố mining instructions.
- Công bố node instructions.
- Công bố wallet.
- Công bố Explorer.
- Công bố quy trình báo cáo lỗi.

## 15.3. Phân phối node

Không để toàn bộ node ban đầu phụ thuộc một máy chủ.

Cần nhiều nhóm độc lập:

- Chạy node tại các khu vực khác nhau.
- Tự quản lý peer.
- Công bố hướng dẫn vận hành.
- Có thể khởi chạy node mà không cần xin phép nhà phát triển.

Seed node chỉ hỗ trợ tìm peer, không có quyền xác định chain hợp lệ.

---

# PHẦN 16. QUẢN TRỊ VÀ NÂNG CẤP

## 16.1. Nguyên tắc

- Không có quyền thay đổi supply tùy ý.
- Không có quyền đóng băng coin tùy ý.
- Không có quyền sửa lịch sử blockchain tùy ý.
- Không có admin key.
- Không có cơ chế nâng cấp bí mật.

## 16.2. Quy trình nâng cấp

1. Đề xuất thay đổi.
2. Viết specification.
3. Phân tích ảnh hưởng.
4. Viết implementation.
5. Viết test vectors.
6. Kiểm thử nội bộ.
7. Kiểm thử testnet.
8. Đánh giá bảo mật.
9. Công bố thời gian triển khai.
10. Kích hoạt theo quy tắc đã công bố.

Consensus upgrade phải được thiết kế để các node không bị chia thành những nhóm có cách diễn giải quy tắc khác nhau ngoài dự kiến.

## 16.3. Phiên bản phần mềm

Cần có:

- Versioning.
- Release notes.
- Changelog.
- Signed release.
- Reproducible builds.
- Upgrade instructions.
- Rollback plan cho phần mềm không ảnh hưởng consensus.
- Quy trình ứng phó khi phát hiện lỗi consensus.

---

# PHẦN 17. QUYỀN RIÊNG TƯ VÀ KHẢ NĂNG MỞ RỘNG

Không cần triển khai mọi tính năng trong phiên bản đầu tiên.

Các hướng nghiên cứu dài hạn:

- UTXO privacy.
- Compact block.
- Pruned node.
- Snapshot synchronization.

Ngoài phạm vi dự án (không phát triển): light client/SPV, payment channels,
atomic swaps, hardware wallet, mobile wallet, multi-signature (kể cả PQ
multisignature), smart contract platform, cùng mọi sàn giao dịch/DeFi/dịch vụ
tài chính bên ngoài blockchain core. Aurelia là một cryptocurrency độc lập:
ví CLI, mining, full node, P2P, lưu trữ/xác minh và RPC/explorer cơ bản.

Mọi tính năng mới phải được đánh giá về:

- Độ phức tạp consensus.
- Tác động đến dung lượng.
- Tác động đến quyền riêng tư.
- Tác động đến khả năng kiểm toán.
- Tác động đến bảo mật lượng tử.

---

# PHẦN 18. VẬN HÀNH LÂU DÀI

## 18.1. Monitoring

Theo dõi:

- Node uptime.
- Peer count.
- Block interval.
- Hashrate.
- Difficulty.
- Chain height.
- Mempool size.
- Disk usage.
- Memory usage.
- Database errors.
- Network propagation.

## 18.2. Incident response

Phải có quy trình xử lý:

- Consensus bug.
- Invalid block.
- Chain split.
- Hashrate attack.
- Network DoS.
- Wallet vulnerability.
- Private key compromise.
- Crypto algorithm vulnerability.
- Supply bug.
- Database corruption.

## 18.3. Phát triển cộng đồng

- Tài liệu cho miner.
- Tài liệu cho node operator.
- Tài liệu cho developer.
- Diễn đàn kỹ thuật.
- Bug bounty.
- Security disclosure.
- Công khai roadmap.
- Công khai các quyết định thay đổi giao thức.

## 18.4. Tính bền vững kinh tế

Phải xây dựng mô hình:

- Chi phí vận hành.
- Chi phí phát triển.
- Tài trợ kiểm toán.
- Tài trợ cơ sở hạ tầng.
- Đóng góp cộng đồng.
- Minh bạch nguồn tài trợ.

Không được tuyên bố dự án phi tập trung nếu một cá nhân vẫn kiểm soát toàn bộ mã nguồn, phát hành và hoạt động mạng lưới.

---

# PHẦN 19. LỘ TRÌNH THỰC HIỆN A–Z

| Giai đoạn | Công việc                    | Kết quả                 |
| --------- | ---------------------------- | ----------------------- |
| 0         | Nghiên cứu blockchain và PQC | Research report         |
| 1         | Hoàn thiện specification     | CONSENSUS.md, specs     |
| 2         | Thiết kế kiến trúc C++       | Repository architecture |
| 3         | Serialization và primitives  | Core data types         |
| 4         | Crypto và PQ signatures      | Ký và xác minh          |
| 5         | Transaction và UTXO          | Giao dịch hoạt động     |
| 6         | Consensus và PoW             | Block validation        |
| 7         | Chainstate và storage        | Blockchain local        |
| 8         | Mining                       | Đào block               |
| 9         | P2P                          | Nhiều node kết nối      |
| 10        | Mempool                      | Giao dịch chờ           |
| 11        | Wallet                       | Gửi và nhận AUR         |
| 12        | RPC                          | API                     |
| 13        | Explorer                     | Tra cứu blockchain      |
| 14        | Private testnet              | Test nhiều node         |
| 15        | Public testnet               | Cộng đồng thử nghiệm    |
| 16        | Audit và stress test         | Báo cáo bảo mật         |
| 17        | Genesis và mainnet           | Mạng chính              |
| 18        | Vận hành                     | Phát triển dài hạn      |

Không đặt ngày mainnet cố định trước khi biết kết quả kiểm thử và kiểm toán.

---

# PHẦN 20. ĐIỀU KIỆN ĐƯỢC PHÉP PHÁT HÀNH MAINNET

Mainnet chỉ được phát hành khi tất cả nhóm điều kiện sau được đáp ứng:

## Consensus

- Có specification hoàn chỉnh.
- Có test vectors.
- Có kiểm thử độc lập.
- Không có lỗi đồng thuận nghiêm trọng.

## Cryptography

- Chữ ký PQ được tích hợp từ thư viện đáng tin cậy.
- Kiểm tra tương thích tiêu chuẩn.
- Kiểm tra side-channel phù hợp.
- Có phương án migration.
- Không sử dụng mật mã tự chế.

## Network

- Nhiều node độc lập đồng bộ.
- Chịu được peer độc hại.
- Có giới hạn tài nguyên.
- Phục hồi được sau mất kết nối.

## Wallet

- Tạo và khôi phục ví.
- Ký giao dịch.
- Xác minh giao dịch.
- Backup.
- Không rò rỉ khóa riêng.

## Economics

- Tổng cung được kiểm chứng.
- Không premine.
- Coinbase validation đúng.
- Phí giao dịch đúng.
- Lịch phát hành không tràn số.

## Security

- Fuzzing.
- Sanitizer.
- Stress testing.
- Independent audit.
- Incident response plan.

## Decentralization

- Nhiều miner độc lập.
- Nhiều node độc lập.
- Mã nguồn công khai.
- Có thể tự xác minh blockchain.
- Không phụ thuộc một server.

---

# PHẦN 21. NHỮNG VIỆC TUYỆT ĐỐI KHÔNG LÀM

1. Không tạo coin trước khi có consensus specification.
2. Không phát hành token trên chain khác rồi gọi đó là Aurelia Layer 1.
3. Không tự viết thuật toán chữ ký.
4. Không tự nghĩ ra cơ chế chống lượng tử chưa được nghiên cứu.
5. Không dùng floating-point trong consensus.
6. Không để Explorer quyết định blockchain hợp lệ.
7. Không để RPC có quyền tùy ý thay đổi trạng thái chain.
8. Không cho miner tự tạo phần thưởng vượt quy định.
9. Không đặt khóa quản trị bí mật.
10. Không quảng bá coin là quantum-proof tuyệt đối.
11. Không phát hành mainnet chỉ để tạo giá thị trường.
12. Không hứa hẹn lợi nhuận hoặc giá trị đầu tư.
13. Không đánh đổi bảo mật consensus để tăng TPS.
14. Không thêm tính năng phức tạp khi chưa kiểm thử tính đúng đắn của core.
15. Không khóa tham số kỹ thuật khi chưa có benchmark và review.

---

# PHẦN 22. DANH SÁCH TÀI LIỆU CHÍNH THỨC CỦA REPOSITORY

```
doc/
├── WHITEPAPER.md
├── ROADMAP.md
├── ARCHITECTURE.md
├── CONSENSUS.md
├── BLOCK_SPEC.md
├── TRANSACTION_SPEC.md
├── NETWORK_SPEC.md
├── ECONOMICS.md
├── CRYPTOGRAPHY.md
├── POST_QUANTUM.md
├── THREAT_MODEL.md
├── SECURITY.md
├── MINING.md
├── WALLET.md
├── RPC.md
├── DATABASE.md
├── UPGRADE_PROCESS.md
├── TESTING.md
└── MAINNET_LAUNCH.md
```

Mỗi tài liệu phải có:

- Mục tiêu.
- Phạm vi.
- Định nghĩa thuật ngữ.
- Quy tắc kỹ thuật.
- Các trường hợp lỗi.
- Security considerations.
- Test vectors hoặc tiêu chí kiểm thử.
- Trạng thái: Draft, Review, Approved hoặc Deprecated.

---

# KẾT LUẬN

Aurelia phải được phát triển như một hệ thống blockchain thực sự, không phải chỉ là chương trình đào coin.

Ba trụ cột của dự án:

**1. Consensus:** PoW, UTXO, phát hành minh bạch, xác minh độc lập.

**2. Security:** C++ được quản lý chặt chẽ, kiểm toán mật mã, bảo vệ node và ví, chuẩn bị cho kỷ nguyên lượng tử.

**3. Sustainability:** Mining có động lực kinh tế, mạng P2P độc lập, cộng đồng node operator và quy trình phát triển công khai.

Mục tiêu cuối cùng là xây dựng một blockchain có thể được người khác tự chạy, tự xác minh, tự đào, tự quản lý tài sản và tiếp tục vận hành ngay cả khi nhóm phát triển ban đầu không còn tham gia.

**Nguyên tắc triển khai:** Đặc tả trước, kiểm thử sau đó mới viết code; testnet trước, audit sau đó mới mainnet.

## **Đánh giá cuối cùng**

Có 3 việc tôi muốn Aurelia làm kỹ hơn các dự án coin nhỏ thông thường:

1. **Chữ ký hậu lượng tử phải là thành phần của giao thức từ genesis**, không phải tính năng thêm vào sau.
2. **Consensus phải có đặc tả và test vector độc lập**, tránh tình trạng mỗi node hiểu một kiểu.
3. **Mainnet phải vượt qua kiểm toán thực sự**, không lấy việc chạy được block làm bằng chứng an toàn.

Đây là bản kế hoạch tổng thể. Bước tiếp theo hợp lý nhất là biến nó thành bộ tài liệu kỹ thuật có tiêu chuẩn triển khai, bắt đầu từ `CONSENSUS.md`, `POST_QUANTUM.md` và `ARCHITECTURE.md`.