# RELEASE_ENGINEERING_F62.md — Quy trình release (Windows/Linux, checksum, ký GPG)

Status: **quy trình hoàn thiện ở mức script + tài liệu; mọi bản build hiện
tại đều UNSIGNED** vì chưa được cấp khóa GPG chính thức của chủ sở hữu.
F62 không tự tạo khóa thay thế và không công bố chữ ký giả.

## 1. Artifact & entry points

| Nền tảng | Lệnh build | Output | Hash nguồn sự thật |
|---|---|---|---|
| Windows x86-64 | `bash scripts/make_release.sh [outdir]` (preset `windows-clang-release`) | `aurelia.exe` + `libsodium.dll` + `SHA256SUMS.txt` | `docs/RELEASE_CANDIDATE_F61.md`, cập nhật tại `docs/RELEASE_CANDIDATE_F62.md` |
| Linux x86-64 | `bash scripts/make_release_linux.sh [outdir]` (cần OpenSSL ≥3.5 prefix, xem workflow CI) | `aurelia` + `SHA256SUMS.txt` | CI artifact `aurelia-linux-release` |

Cả hai script đều đặt `SOURCE_DATE_EPOCH=1735689600` mặc định và ghi
`SHA256SUMS.txt` (bản Windows từ F62 hash cả `libsodium.dll` khi có mặt —
trước đây chỉ hash exe).

## 2. Versioning

- Phiên bản nguồn: `project(Aurelia VERSION 0.1.0)` trong `CMakeLists.txt`
  (đổi số phải kèm commit riêng, không đổi âm thầm trong đợt đóng gói).
- Tag phát hành đề xuất: `vX.Y.Z` cho bản chính thức, `vX.Y.Z-rc.N` cho
  release candidate; RC **không bao giờ** được ghi đè — bản RC mới tạo
  thư mục/hash mới và ghi thành lịch sử trong `docs/RELEASE_CANDIDATE_F*.md`.
- Mỗi bản RC ghi rõ: commit nguồn, hash từng binary, kích thước, CI run,
  dependency manifest (mẫu: F61/F62).

## 3. Reproducibility

Đã cấu hình sẵn: `-ffile-prefix-map` cho source/build dir (CMakeLists
gốc), `SOURCE_DATE_EPOCH` cố định cho PE timestamp. Kiểm chứng:

- CI Linux: build hai cây sạch, `cmp` hai binary (job `linux-release`).
- F62 (máy Windows hiện tại): rebuild độc lập vào thư mục mới cho SHA256
  **trùng khớp tuyệt đối** với RC F61 `9ca1df9d…` — bằng chứng trong
  `docs/RELEASE_CANDIDATE_F62.md`.

Điều kiện để tái lập: cùng compiler (LLVM-MinGW clang đi kèm preset ở
Windows; clang của `ubuntu-latest` ở Linux CI), cùng prefix `.deps`
(OpenSSL 3.5.4 tĩnh, LevelDB), cùng `SOURCE_DATE_EPOCH`. Lệch toolchain
có thể đổi byte không mang ngữ nghĩa — khi đó **không** kết luận "khác
nguồn", mà ghi rõ điều kiện lệch theo mục 8 của F62 checklist.

## 4. Dependency manifest

Bảng thành phần & phiên bản nằm trong `docs/RELEASE_CANDIDATE_F61.md`
mục "Dependency manifest" (OpenSSL 3.5.4 source tĩnh; libsodium vendored
1.0.22 Windows / system 1.0.18 Linux; LevelDB `.deps`/distro 1.23;
Snappy; pq-crystals vendored). Tại thời điểm bàn giao, **phải** đối chiếu
lại với `CMakeCache.txt` của thư mục build thực tế và ghi vào RC mới —
manifest là bằng chứng, không phải khẳng định suông.

## 5. GPG detached-signature workflow

- Ký: `AURELIA_RELEASE_GPG_KEY=<full-40-hex-fingerprint> bash scripts/sign_release.sh <dir>`
  (script `scripts/sign_release.sh`). Script bắt buộc fingerprint đầy đủ
  40 hex và khóa **secret** khớp đúng fingerprint đó trong keyring cục bộ
  (key ID ngắn/bị trùng không đủ điều kiện — F63); thiếu khóa → exit 2,
  không tạo khóa, không ký.
- `scripts/make_release*.sh` cũng tự ký khi biến trên được đặt; không đặt
  thì in rõ "release is unsigned".
- Xác minh: `bash scripts/verify_release.sh <dir>` (checksum + `gpg --verify`
  khi có `.asc`; thêm `--strict` để buộc phải có chữ ký), hoặc PowerShell
  `scripts/verify_release.ps1 -Dir <dir> [-Strict]` trên Windows.
- Public key của chủ sở hữu phải được công bố kèm fingerprint qua kênh
  đã xác thực độc lập trước khi có bản signed đầu tiên; quy trình cấp và
  thu hồi khóa là **blocker thuộc chủ sở hữu** (xem mục 9).

## 6. Cài đặt (installation)

Windows: tải thư mục release, chạy bước "Binary verification" mục 7, đặt
`aurelia.exe` + `libsodium.dll` cạnh nhau, chạy lệnh đầu tiên:
`aurelia --network regtest info` (kiểm tra binary chạy được) rồi
`aurelia wallet newenc <path>` để tạo ví mã hóa.
Linux: tải artifact, `chmod +x aurelia`, kiểm tra checksum, chạy tương tự
(phụ thuộc runtime: libsodium/leveldb/snappy của distro theo manifest).

## 7. Binary verification (trước khi tin cậy bất kỳ bản tải nào)

```bash
bash scripts/verify_release.sh <dir>            # Linux/macOS/Git-Bash
powershell -File scripts\verify_release.ps1 -Dir <dir>   # Windows
sha256sum -c SHA256SUMS.txt                     # tối thiểu, không chữ ký
```
Chữ ký GPG (khi đã có khóa chính thức) là lớp xác thực gốc; SHA256 chỉ
chứng minh toàn vẹn so với file sums đi kèm.

## 8. Nâng cấp, sao lưu/khôi phục

Theo `doc/OPERATIONS.md` + script F62 (`docs/OPERATIONS_RUNBOOK_F62.md`):
dừng sạch node → `scripts/backup_node.sh` → thay binary → khởi động →
đối chiếu `/info` (height/tip) với giá trị trước nâng cấp. Rollback: giữ
thư mục release cũ + backup trước nâng cấp; format version tăng thì bắt
buộc restore từ backup.

## 9. Release checklist (bắt buộc trước khi gọi là "bản phát hành")

- [ ] Commit nguồn đóng băng; working tree sạch; ghi `git rev-parse HEAD`.
- [ ] Windows + Linux build từ commit đó; hai hash ghi vào RC mới.
- [ ] `SHA256SUMS.txt` sinh từ chính artifact; `verify_release` PASS.
- [ ] Dependency manifest đối chiếu `CMakeCache.txt` tại thời điểm build.
- [ ] Reproducibility: rebuild độc lập khớp hash **hoặc** ghi rõ lệch do
      toolchain kèm điều kiện.
- [ ] CI xanh trên commit đó (ghi run id).
- [ ] GPG: ký bằng khóa chính thức của chủ sở hữu **hoặc** ghi rõ UNSIGNED
      kèm lý do — không có trạng thái trung gian mơ hồ.
- [ ] Không đính kèm cấu hình mạng testnet/mainnet chưa được phê duyệt.

## 10. Blocker thuộc chủ sở hữu

1. Cung cấp/cấu hình khóa ký GPG chính thức (+ công bố fingerprint).
2. Phê duyệt tham số Public Testnet nếu bản release kèm cấu hình đó.
3. (Tùy chọn) Kênh phân phối chính thức (trang tải + mirror) — hạ tầng
   ngoài phạm vi repo.
