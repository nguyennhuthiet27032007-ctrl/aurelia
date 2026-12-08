# Đưa AURELIA lên công khai — các bước (làm một lần, ~5 phút)

Gói này đã sẵn sàng phát hành: mã nguồn C++, ví đồ họa web (trong `index.html`), tài liệu.
Chỉ còn bước đăng nhập tài khoản của chính người sở hữu — không ai khác làm thay được.

## Cách 1 — GitHub qua web (đơn giản nhất, không cần cài gì)

1. Vào https://github.com — đăng nhập / tạo tài khoản (miễn phí).
2. Bấm **+** (góc phải) → **New repository** → đặt tên `aurelia` → chọn **Public** → **Create repository**.
3. Trong trang repo mới: bấm **uploading an existing file** → kéo toàn bộ thư mục này vào (trừ `src/libsodium/libsodium.dll.a` nếu có; giữ file `.dll`).
4. Bấm **Commit changes**. Xong — repo công khai.
5. (Tuỳ chọn) **Settings → Pages → Source: Deploy from a branch → `main` / `(root)`** để trang ví + diễn đàn có địa chỉ `https://<tên>.github.io/aurelia/`.

## Cách 2 — GitHub bằng dòng lệnh (nếu đã cài git + gh)

```bat
cd aurelia
git init
git add -A
git commit -m "AURELIA (AER): independent chain, web wallet, docs"
gh repo create aurelia --public --source=. --remote=origin --push
```

## Cách 3 — Netlify Drop (chỉ trang web, không cần tài khoản repo)

1. Vào https://app.netlify.com/drop (đăng nhập miễn phí).
2. Kéo thư mục `aurelia/` vào. Trang + ví đồ họa sẽ có địa chỉ công khai ngay.

## Kiểm tra trước khi bấm Publish (đã làm ở phía dự án)

- [x] Quét toàn gói: không có file bí mật nào (`miner_mnemonic.txt`, `node_key_*.txt`, chuỗi riêng).
- [x] `.gitignore` chặn mọi file khóa/mnemonic/chuỗi runtime.
- [x] Build lại từ mã nguồn trong thư mục sạch: `ALL TESTS PASS`.
- [x] Ví đồ họa đối chiếu số dư với node trên chuỗi demo thật: khớp từng micro-AER.

## Lưu ý trung thực

AER là phần mềm chạy thật nhưng chưa có sàn niêm yết hay giá thị trường; số dư là AER trên chuỗi của chính mạng này, chưa quy đổi sang tiền pháp định. Đừng gửi tiền pháp định vào bất kỳ quy trình nào ngoài phần mềm này.
