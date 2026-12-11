# RELEASE_CANDIDATE_F61.md — Bản Release Candidate (unsigned)

Status: **Release Candidate, UNSIGNED.** Không có khóa GPG nào được cấu
hình trong môi trường này; không tự tạo khóa thay thế rồi tuyên bố là chữ
ký chính thức. Xác minh tính toàn vẹn hiện tại bằng SHA256SUMS đi kèm.

## Artifact đã build và đo

| Nền tảng | File | SHA256 | Kích thước | Ghi chú |
|---|---|---|---|---|
| Windows x86-64 | `aurelia.exe` | `9ca1df9d7429eac5e2faded7b6dc038c2b868eae58b7586fb14afcc81ddeb32b` | 6.878.208 B (+ `libsodium.dll` 462.848 B) | `scripts/make_release.sh`, preset `windows-clang-release`, `SOURCE_DATE_EPOCH=1735689600` |
| Linux x86-64 | `aurelia` | `6bd9d9b0d499048f6976028ccd07f40f34dce41fa56bd850125db8175bf4c969` | 8.328.664 B | Artifact `aurelia-linux-release` của CI run 48679105196. (Số 8.328.352 B trong bản F61 đầu tiên là lỗi chép tay; đo lại tại F62 — xem RELEASE_CANDIDATE_F62.md. Hash không đổi.) |

Hai hash trên thuộc các binary được build từ source tại commit gốc của
đợt F61 (trước các commit docs/wallet-fix sau đó trong cùng đợt — binary
mang theo đúng mã nguồn tại thời điểm build; mọi thay đổi sau đó đều có
trong git history và CI artifact mới hơn được tạo ở mỗi lần push).

## Dependency manifest

| Thành phần | Phiên bản / nguồn | Ghi chú |
|---|---|---|
| OpenSSL | 3.5.4 (từ source, tĩnh) | CI và build cục bộ đều tự build 3.5.x vì SLH-DSA EVP; `scripts/make_release_linux.sh` dùng `$HOME/openssl35` |
| libsodium | Windows: vendored 1.0.22 (header + `libsodium.dll`); Linux: system 1.0.18 (các symbol còn dùng đều có từ 1.0.18 sau khi SHA3 chuyển sang OpenSSL ở F49) | SHA3-256/512 không còn phụ thuộc libsodium |
| LevelDB | Windows: prefix `.deps` cục bộ; Linux: `libleveldb-dev` của distro (soname 1.23.0 trong CI) | Storage format v1 |
| Snappy | theo LevelDB (Linux: `libsnappy-dev`) | Nén snapshot |
| Compiler | Windows: LLVM-MinGW clang đi kèm preset; Linux CI: clang của runner `ubuntu-latest` (apt) | C++20 |
| CMake/Ninja | CMake ≥3.20, Ninja | Xem `CMakePresets.json` (Windows) và `scripts/make_release_linux.sh` |

## Cách build lại để đối chiếu

```bash
# Windows: dùng preset có sẵn trong CMakePresets.json
cmake --preset windows-clang-release && cmake --build --preset release
# hoặc: bash scripts/make_release.sh dist

# Linux (Debian/Ubuntu, đã cài các gói trong workflow CI):
bash scripts/make_release_linux.sh dist-linux
```

Kiểm tra checksum sau khi tải: `sha256sum -c SHA256SUMS.txt` trong thư mục
chứa binary (script release tự sinh file này; trên Windows dùng
`certutil -hashfile aurelia.exe SHA256`).

## Cấu hình vận hành đi kèm

- `ops/seed-node.env.example` — mẫu biến môi trường cho seed node.
- `ops/monitoring.md` — endpoint giám sát và ngưỡng cảnh báo.
- Vận hành/sao lưu/nâng cấp: `docs/TESTNET_OPERATOR_GUIDE.md` và
  `doc/OPERATIONS.md`.

## Điều kiện còn thiếu để gọi là bản phát hành chính thức

1. Khóa ký GPG của chủ sở hữu (`AURELIA_RELEASE_GPG_KEY`) để ký
   `SHA256SUMS.txt` — hiện tại mọi binary đều unsigned.
2. Phê duyệt tham số Public Testnet (`docs/PUBLIC_TESTNET_PARAMETERS.md`)
   trước khi bất kỳ binary nào được công bố kèm cấu hình mạng đó.
3. Independent audit (không thuộc đợt này).
