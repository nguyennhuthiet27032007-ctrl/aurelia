# PUBLIC_TESTNET_PARAMETERS.md — Tham số Public Testnet ĐỀ XUẤT (chưa phê duyệt)

Status: **PROPOSED — mọi giá trị dưới đây cần owner phê duyệt trước khi dùng.**
Chưa có testnet công khai nào được mở từ các giá trị này, chưa có genesis
testnet chính thức nào được tạo/đóng băng, và chúng không xuất hiện trong
bất kỳ bản phát hành binary công khai nào. Code hiện chứa các giá trị này
chỉ để cơ chế network separation (magic/prefix/genesis/storage/handshake)
được triển khai và kiểm thử trong môi trường cách ly.

## Giá trị đề xuất trong code (`make_testnet()`, `src/consensus/params.cpp`)

| Tham số | Đề xuất | Trạng thái |
|---|---|---|
| `chain_id` | 3 | PROPOSED |
| `network_name` | `testnet` | PROPOSED |
| `network_magic` | `0x54525541` ("AURT") | PROPOSED, cần owner chốt |
| `address_prefix` | `aut1` | PROPOSED, cần owner chốt |
| `genesis_timestamp` | 1767225600 (2026-01-01T00:00:00Z) | PROPOSED |
| `pow_limit` / `initial_target` | 2 byte 0 đầu + toàn 0xff (~2^496, đào bằng CPU được) | PROPOSED |
| `min_target` | `pow_limit / 2^32` (cùng công thức mainnet) | theo pow_limit |
| `allow_legacy_signatures` | false (chỉ ML-DSA-65 như mainnet) | đề xuất |
| `default_p2p_port` / `default_rpc_port` | 19331 / 19332 | PROPOSED |
| `default_data_dir` | `testnet` | PROPOSED |
| Genesis hash suy ra từ các giá trị trên | `577c9a2e…` (xem mục dưới) | **CHƯA đóng băng** |

## Genesis hash hiện tại suy ra từ code

```
aurelia --network testnet info      (hoặc: aurelia info 3)
genesis=577c9a2e9d45889156074cf5e108295c3c173873d6c1445f6177ae424bd9aa8a7a9f2730689beeb39977ea1947e8bb74e3d3b3e35de27abd47f482d620c1bc16
```

Giá trị này thay đổi nếu bất kỳ tham số đề xuất nào ở trên thay đổi.
Nó là đầu ra kiểm thử của cơ chế, **không phải** genesis testnet chính thức.

## Việc owner cần phê duyệt trước khi mở Public Testnet

1. Toàn bộ bảng tham số trên (đặc biệt magic, prefix, genesis timestamp, initial target).
2. Thời điểm tạo genesis chính thức + người tạo + cách công bố/hash để cộng đồng tái lập.
3. Seed nodes: số lượng, nhà khai thác độc lập, identity fingerprint để pin strict,
   và (nếu có) DNS seed + domain.
4. Cổng mặc định và quy ước thư mục dữ liệu cho operator.
5. Chính sách faucet (giới hạn phát, chống lạm dụng) và explorer công khai.
6. Tiêu chí đóng giai đoạn testnet và xử lý chain testnet sau khi mainnet launch.

## Đối chiếu với mainnet hiện hữu (không thay đổi ở F50)

| | Mainnet | Regtest |
|---|---|---|
| chain_id | 1 | 2 |
| magic | `0x31525541` ("AUR1") | `0x32474552` ("REG2", nội bộ) |
| prefix | `aur1` | `aur1` |
| genesis timestamp | 1735689600 | 1735689600 |
| genesis hash | `416a1853…` (pin trong test) | `226f65f5…` (pin trong test) |

Mainnet genesis và consensus parameters không bị F50 sửa đổi.
