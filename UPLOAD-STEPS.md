# Đưa AURELIA lên GitHub — bấm từng bước (2 phút)

Thư mục cần đẩy là: `D:\TINS-10B\release\aurelia\` (107 file, 1.8 MB — đã quét sạch, không có file bí mật nào).

## Bước 1 — Tạo repository trống

1. Mở https://github.com/new
2. Repository name: `aurelia`
3. Chọn **Public**
4. **KHÔNG** tích "Add a README" / "Add .gitignore" / license (thư mục đã có sẵn cả ba)
5. Bấm **Create repository**

## Bước 2 — Kéo-thả toàn bộ thư mục vào

1. Trong trang repo vừa tạo, bấm chữ **"uploading an existing file"** (dòng chữ nhỏ giữa trang)
2. Mở File Explorer tại `D:\TINS-10B\release\aurelia\`, bôi đen **mọi thứ bên trong** thư mục đó
   (gồm cả `.gitignore`), kéo thả vào cửa sổ trình duyệt
3. Đợi tải lên xong → bấm nút xanh **Commit changes**

> ⚠️ Kéo **nội dung bên trong** thư mục, đừng kéo cả thư mục `aurelia` vào trong repo
> (sẽ thành `aurelia/aurelia/...`). File `index.html` phải nằm ngay gốc repo.

## Bước 3 — Bật trang web công khai (tuỳ chọn, 1 phút)

1. Vào **Settings** (tab trên cùng của repo) → **Pages**
2. Mục *Build and deployment → Source*: chọn **Deploy from a branch**
3. Branch: `main` · Thư mục: `/ (root)` → **Save**
4. Đợi ~1 phút, trang ví + diễn đàn sẽ có địa chỉ:
   `https://<tên-tài-khoản-của-ông>.github.io/aurelia/`

## Sau khi lên xong

- Gửi tôi link repo, tôi kiểm tra lại từ bên ngoài (tải về, build, chạy test) và báo xác nhận.
- Muốn tôi đẩy tiếp các bản mới sau này: ông chỉ cần login `gh auth login` một lần tại máy là được.

## Nhắc thật

Repo công khai chỉ chứa **mã nguồn + trang web + tài liệu**. Chuỗi demo, ví và khóa node
của ông nằm ở thư mục khác (`miner-first/`) và **không** nằm trong gói này — an toàn để public.
AER là phần mềm chạy thật, chưa có sàn niêm yết hay giá thị trường (đã ghi rõ trong README của repo).
