# RELEASE_CANDIDATE_F62.md — Kiểm chứng RC (F62) tại commit c1b471c

Status: **xác minh tính nhất quán của RC F61 tại base commit `c1b471c`;
không phát hành binary mới, không ghi đè RC trước.** Các thay đổi F62 là
docs/scripts độc lập (không sửa `src/`), nên mã nguồn biên dịch tại
`c1b471c` trùng với mã nguồn tại thời điểm build F61 (`f32697a` + docs).

## 1. Kết quả đối chiếu (đo thật tại F62, 2026-12-11)

| Hạng mục | Kỳ vọng (F61) | Đo tại F62 | Kết luận |
|---|---|---|---|
| Source commit | `c1b471c` docs sau F61 | `git rev-parse HEAD` = `c1b471c`, working tree sạch trước F62 | khớp |
| Windows `aurelia.exe` SHA256 | `9ca1df9d7429…b32b` | binary hiện có trong `build/cmake-release`: `9ca1df9d7429…b32b` (6.878.208 B) | **khớp tuyệt đối** |
| Windows rebuild độc lập | — | build mới vào thư mục riêng (`SOURCE_DATE_EPOCH=1735689600`, tests OFF) cho **cùng SHA256 `9ca1df9d…`** | reproducibility CONFIRMED trên máy này |
| `libsodium.dll` SHA256 | không ghi trong F61 | `f656aeb789bfc3a2ac587fae1d7cfe278bbe8ce73f28da73b4d08282ea8f9fe3` | ghi bổ sung (F62) |
| Linux `aurelia` SHA256 | `6bd9d9b0d499…c969` | artifact `aurelia-linux-release` tải từ CI run 48679105196: `6bd9d9b0d499…c969` | **khớp tuyệt đối** |
| Linux kích thước | ghi 8.328.352 B | artifact thực tế **8.328.664 B** | **sai số chép tay trong F61** (hash đúng nên nội dung không đổi) — đã sửa ghi chú tại F61 doc |
| Genesis testnet (tham số đề xuất) | `577c9a2e…bc16` | `aurelia --network testnet info` tại F62 cho cùng hash | khớp; vẫn **chưa đóng băng** |
| Genesis mainnet | `416a1853…8aa2986a94b63610b7f95d3dd14a04a8a` | binary F62 in cùng giá trị | khớp, không thay đổi |

## 2. Dependency manifest — nhất quán?

Đối chiếu `RELEASE_CANDIDATE_F61.md` với cây build thực tế tại F62:
`.deps/openssl-install` (3.5.4), `.deps/leveldb-install`, vendored
libsodium dùng ở Windows, system libsodium ở Linux CI — khớp manifest.
Lưu ý quy trình (không phải lệch tại thời điểm này): manifest phải luôn
được đối chiếu lại với `CMakeCache.txt` của chính thư mục build phát
hành (RELEASE_ENGINEERING_F62 mục 4).

## 3. SHA256SUMS & build instructions

- Script Windows từ F62 hash cả `libsodium.dll` (trước đây chỉ hash exe) —
  quy trình chặt hơn, không đổi binary.
- Lệnh build lại trong F61 doc vẫn đúng; đã thực thi thành công tại F62
  cho Windows (mục 1). Linux build lại nằm trong CI (job linux-release,
  kèm bước rebuild `cmp`).
- Xác minh tải xuống: `scripts/verify_release.sh` / `.ps1` (F62); checksum
  tối thiểu bằng `sha256sum -c SHA256SUMS.txt`.

## 4. CI artifact

Linux binary đối chiếu ở trên chính là artifact của
https://github.com/nguyennhuthiet27032007-ctrl/aurelia/actions/runs/48679105196
(F61, SUCCESS cả hai job: release + fuzz-tsan). F62 bổ sung bước kiểm tra
genesis-tool + cú pháp script vào cùng workflow; run đầu tiên của nhánh
F62 là 48683042161 SUCCESS cả hai job tại commit `5a18d13` (validate PASS,
freeze REFUSED đúng thiết kế). Số run cũ không bị ghi đè.

## 5. Phát hiện & xử lý trong đợt này

1. **Kích thước Linux ghi sai 312 byte trong F61 doc** — nguyên nhân: chép
   tay số liệu thay vì sinh từ artifact. Xử lý: sửa ghi chú trong F61,
   và quy trình từ F62 đo mọi số liệu RC bằng lệnh (sha256sum/ls) rồi mới
   ghi vào tài liệu.
2. `scripts/make_release.sh` trước đây không hash `libsodium.dll` trong
   SHA256SUMS dù có ship kèm — đã sửa script (hash mọi file phát hành).

## 6. Trạng thái ký

UNSIGNED. Không có khóa GPG chính thức trong môi trường; không tạo khóa
thay thế, không công bố chữ ký. Điều kiện để chuyển signed: RELEASE_
ENGINEERING_F62 mục 5 + blocker của chủ sở hữu mục 10.
