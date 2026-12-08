# AURELIA (AER) — Thông tin công khai (mọi thứ đều mở cho kiểm chứng)

## Danh tính
- Tên: AURELIA | Ký hiệu: AER | Đơn vị nhỏ nhất: 10^-8 AER (gọi là aurat)
- Tagline: "AURELIA — capped at 10 billion. Mined by everyone, owned by no one."
- Tên dự phòng nếu trùng thương hiệu: NOVARA (NOVA), VELMORA (VEL), ORISON (ORI)

## Cung và phát hành (cứng trong mã nguồn, không đổi)
- Tổng cung tối đa: 10.000.000.000 AER. Premine: 0. Genesis reward: 0.
- Reward đầu: 100 AER/block = miner 95 (95%) + treasury 5 (5%). Lưu ý trung thực: treasury hiện ghi vào tài khoản công khai `__treasury__`; ví multisig để chi tiêu khoản này chưa được cài — số AER đó tích lũy trên sổ cái nhưng chưa có cơ chế chi đúng chuẩn.
- Giảm nửa thưởng mỗi 50.000.000 block (~951 năm). Sau 100 năm phát hành ~525.960.000 AER (~5,26% tổng cung); sau 1.000 năm ~52,6%.
- File kiểm chứng: docs/emission-schedule.csv + lệnh `aurelia_node.exe info` / `test` (in trực tiếp từ mã nguồn)

## Độ khó và đào khi ít người
- Mục tiêu 600s/block. Retarget mỗi 2.016 block.
- Khi ít thợ đào: độ khó giảm NHANH (tối đa /8 mỗi epoch trước làm mượt), có sàn MIN_DIFFICULTY=0.001 để một máy nhà vẫn đào ra block.
- Khi nhiều thợ đào: độ khó tăng CHẬM (tối đa x2 mỗi epoch) để không sốc.
- Chia thưởng theo share đóng góp hợp lệ, không theo đầu người (chống Sybil).
- Kinh tế thợ đào nhỏ (mô hình BTC-style, difficulty cơ sở 139.698 = 1 TH/s tự đào 600s/block một mình):
  mức phát hành tối đa 5.259.600 AER/năm khi độ khó giữ nhịp 600s/block (điện tốn tùy máy đào, độ khó tự chỉnh).
  Giá thật và tiền điện phải tự tính lại theo máy đào thực tế; độ khó tự chỉnh về nhịp 600s/block.

## Minh bạch
- Mọi thông số nằm trong mã nguồn C++ mở ở `src/` (`consensus.h` là nguồn sự thật duy nhất) — không thông số ẩn, không premine trá hình.
- Treasury chỉ nhận đúng 5% emission theo thuật toán, không có quyền in thêm.
- Phần mềm hiện tại là node C++ chạy thật, ví đồ họa chạy thật và P2P có bắt tay ký số — đã kiểm chứng đào thật, đồng bộ hai node, từ chối peer giả và khôi phục sau khi bị giết tiến trình. Bằng chứng đã có trên máy kiểm thử và bản clone công khai trên GitHub.
- AER chưa có sàn niêm yết hay giá thị trường. Không hứa lợi nhuận ở bất kỳ kênh nào.
