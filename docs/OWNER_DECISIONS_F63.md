# OWNER_DECISIONS_F63.md — Quyết định chờ chủ sở hữu (F63)

Tài liệu này liệt kê các quyết định **chỉ chủ sở hữu được phê duyệt**.
F63 không tự phê duyệt bất kỳ mục nào và không tự chọn tham số consensus.
Mọi trạng thái dưới đây là **PENDING** tại thời điểm tạo (2026-12-11);
khi chủ sở hữu quyết định, ghi APPROVED/REJECTED kèm ngày và căn cứ trong
chính mục đó (không sửa ngược lịch sử các mục khác).

Thứ tự khuyến nghị về mặt kỹ thuật: 7 → 1 → 6 (audit có thể chạy trên
bản đóng băng đề xuất) → 2 → 5 → mở testnet; 3 và 4 có thể làm song song
nhưng 4 là điều kiện của mọi bản phát hành signed.

---

## 1. Bộ tham số Public Testnet

- **Cần quyết định:** toàn bộ bảng tham số trong
  `docs/PUBLIC_TESTNET_PARAMETERS.md` (đang ở trạng thái PROPOSED trong
  cả tài liệu lẫn `scripts/genesis-parameters.proposed.json`).
- **Đề xuất hiện tại (từ `make_testnet()`, `src/consensus/params.cpp`):**
  chain_id 3; network_magic `0x54525541` ("AURT"); address_prefix `aut1`;
  genesis_timestamp 1767225600 (2026-01-01T00:00:00Z); pow_limit/
  initial_target kiểu 2 byte 0 đầu (~2^496, đào bằng CPU được);
  min_target = pow_limit/2^32; allow_legacy_signatures = false;
  ports 19331/19332; data dir `testnet`. Genesis hash suy ra:
  `577c9a2e…bc16` (chưa đóng băng).
- **Hậu quả kỹ thuật/bảo mật:** mọi giá trị nhận diện (magic, prefix,
  genesis) bất biến sau khi đóng băng — đổi một trường là một mạng khác
  với genesis hash khác; magic/prefix trùng mainnet sẽ gây nhầm lẫn tiền
  giữa hai mạng (tool genesis hiện từ chối mọi trùng lặp này).
- **Trạng thái:** PENDING

## 2. Genesis freeze và thời điểm đóng băng

- **Cần quyết định:** thời điểm tạo genesis chính thức, người tạo, và
  quy trình công bố (hash + cách tái lập) trước khi seed đầu tiên chạy.
- **Đề xuất:** chỉ đóng băng sau khi (a) mục 1 được APPROVED trong cả
  tài liệu lẫn file JSON, (b) có ≥1 seed node và ≥1 checkpoint hash
  (launch gate của `genesis_tool.py freeze` — công cụ từ chối mọi trường
  hợp còn lại, kể cả khi sửa thiếu trường hay sai định dạng), (c) ≥2
  operator độc lập tái lập genesis hash khớp nhau từ cùng commit.
- **Hậu quả:** đóng băng sai/thiếu thông tin công bố không thể sửa tại
  chỗ — chỉ có thể khởi tạo lại một mạng testnet mới; ngược lại trì
  hoãn đóng băng không tốn gì ngoài thời gian.
- **Trạng thái:** PENDING

## 3. Chính sách khôi phục ví khi mất file

- **Cần quyết định:** Aurelia hiện **không có mnemonic**; mất file ví
  (plaintext hoặc `AURENC1`) là mất coin vĩnh viễn.
- **Lựa chọn đề xuất để cân nhắc:** (A) giữ nguyên — chỉ khôi phục từ
  bản sao lưu file mã hóa (`wallet backup/restore`), tài liệu cảnh báo
  rõ cho người dùng testnet; (B) thiết kế khôi phục bằng cụm từ/seed
  phrase — là tính năng mới cần đặc tả, kiểm toán riêng, ngoài phạm vi
  F63; (C) khôi phục qua bên thứ ba — không khuyến nghị cho thiết kế
  hiện tại.
- **Hậu quả:** (A) đơn giản, bề mặt tấn công nhỏ nhất nhưng mất file =
  mất tiền (chấp nhận được với test coin vô giá trị; nguy hiểm nếu áp
  dụng cho mainnet); (B) thân thiện người dùng hơn nhưng thêm bề mặt
  đánh cắp cụm từ và bắt buộc kiểm toán trước khi dùng thật.
- **Trạng thái:** PENDING

## 4. Khóa GPG chính thức và fingerprint

- **Cần quyết định:** cấp/cấu hình khóa ký phát hành chính thức của chủ
  sở hữu, công bố fingerprint (40 hex) qua kênh đã xác thực độc lập, và
  quy trình thu hồi/thay khóa khi lộ. F62/F63 không tự tạo khóa thay thế;
  mọi binary hiện tại đều UNSIGNED và script ký từ chối key ID ngắn.
- **Đề xuất:** khóa offline (signing trên máy không mạng), fingerprint
  công bố đồng thời trong repo (sau khi chủ sở hữu ký) và ngoài repo;
  `verify_release.sh --strict` là cổng xác minh cho người tải.
- **Hậu quả:** chưa có khóa → không có bản signed, người dùng chỉ dựa
  được vào SHA256SUMS đi kèm (chống hỏng dữ liệu, không chống giả mạo
  kênh phân phối); lộ khóa mà không thu hồi kịp thời đánh mất ý nghĩa
  chữ ký cho mọi bản đã ký bằng khóa đó.
- **Trạng thái:** PENDING (chưa có khóa, không có fingerprint được công bố)

## 5. Hạ tầng tối thiểu: seed, explorer, faucet

- **Cần quyết định:** số lượng/nhà khai thác seed node độc lập, việc
  công bố fingerprint identity để pin `strict`, domain/DNS seed (tùy
  chọn), cách phơi explorer, và chính sách phát faucet.
- **Đề xuất tối thiểu:** ≥2 seed do các nhà khai thác độc lập chạy 24/7,
  fingerprint pin strict phân phối out-of-band; explorer read-only qua
  reverse-proxy + TLS thật (RPC observer sẵn có, tách bạch khỏi node
  ghi); faucet theo mặc định của `scripts/faucet.py` (trần 100.000
  atomic units/lần ≈ 0,001 AUR, cooldown 3.600s/địa chỉ, ví operator
  mã hóa mở bằng `--password-stdin`) với tổng vốn phát do chủ sở hữu
  cấp và theo dõi.
- **Hậu quả:** 1 seed duy nhất = điểm bootstrap tin cậy đơn lẻ (tofu lần
  đầu là bề mặt tấn công đã biết); faucet không giới hạn bị rút cạn và
  tạo động lực spam; explorer phơi RPC ghi ra Internet làm lộ bề mặt
  tấn công không cần thiết.
- **Trạng thái:** PENDING

## 6. Đơn vị kiểm toán độc lập

- **Cần quyết định:** chọn đơn vị kiểm toán bên thứ ba, phạm vi/ngân
  sách và thời điểm (trước đóng băng genesis mục 2 hay song song với
  testnet công khai — test coin vô giá trị nên rủi ro chấp nhận được là
  quyết định của chủ sở hữu).
- **Đề xuất phạm vi:** toàn bộ checklist bắt buộc trong
  `docs/AUDITOR_HANDOFF_F62.md` §5, ưu
  tiên rà patch seeded-keygen ML-DSA và equivalence của fast-path
  validate; bắt buộc hoàn tất trước mainnet theo
  `docs/TESTNET_READINESS.md`.
- **Hậu quả:** lỗi phát hiện sau khi đã đóng băng genesis buộc phải sửa
  bằng nâng cấp phối hợp hoặc khởi tạo lại mạng; audit trước đóng băng
  đắt hơn về lịch trình nhưng rẻ hơn nhiều về phối hợp vận hành.
- **Trạng thái:** PENDING (chưa có đơn vị, chưa có báo cáo)

## 7. Quyết định merge F62 vào main

- **Cần quyết định:** chấp thuận merge PR từ `f62-external-validation`
  vào `main` (F63 không tự merge).
- **Phạm vi PR:** docs + scripts vận hành/phát hành + genesis tool có
  cổng phê duyệt; **không thay đổi consensus, genesis mainnet hay
  binary** (binary F61 không đổi, hash đã tái lập kiểm chứng tại F62).
  Bằng chứng: CI trên nhánh (xem PR) và rà soát F63 trong
  `AUDITOR_HANDOFF_F62.md` mục bằng chứng.
- **Hậu quả:** merge đưa các công cụ/cổng kiểm soát mới vào main
  (kể cả các refusal mặc định như freeze/sign — đều là hành vi an toàn
  theo thiết kế); không merge thì main giữ nguyên trạng thái F61 và các
  script F62 chỉ tồn tại trên nhánh.
- **Trạng thái:** PENDING — PR đã được tạo:
  https://github.com/nguyennhuthiet27032007-ctrl/aurelia/pull/1
  (OPEN, CI xanh trên nhánh). Việc merge chờ phê duyệt rõ ràng của chủ
  sở hữu; tác giả không tự merge.
