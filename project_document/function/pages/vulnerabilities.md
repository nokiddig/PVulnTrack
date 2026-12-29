# Danh sách Vulnerability

**Đường dẫn** `/vulnerabilities`.

Mục **Vulnerabilities** trên thanh bên mở danh sách với mã báo cáo, tiêu đề, tên application, mức độ, trạng thái, người xử lý và thời điểm cập nhật. Chọn một báo cáo để mở [Chi tiết Vulnerability](vulnerability-details.md) tại `/vulnerabilities/{id}`.

- Admin thấy báo cáo của mọi application đang hoạt động. Lead và Pentester thấy báo cáo của application có membership, gồm cả bản nháp.
- Developer chỉ thấy báo cáo đã công bố trong application đang hoạt động mà họ có membership.
- Danh sách mặc định sắp theo mức độ giảm dần (Critical trước), cùng mức thì cập nhật sau đứng trước. Có thể đổi sang cập nhật gần nhất, hạn xử lý, trạng thái hoặc mã báo cáo (DEC-14).
- Lọc theo application, trạng thái và mức độ. Đánh dấu **Chưa đóng** để chỉ xem báo cáo có trạng thái khác Fixed và Won't fix. Có các lựa chọn gộp: mức độ **Critical + High** và engagement **Đang diễn ra** (DEC-14); [Trang chủ](home.md) dùng chúng để mở danh sách đầy đủ. Mọi vai trò lọc được theo từng engagement đang hoạt động thuộc application mình có quyền; chọn application thì ô Engagement chỉ còn engagement của application đó. Trang giữ lựa chọn trong URL và hiển thị lại các giá trị đã chọn, kể cả khi bộ lọc không có kết quả. Tra cứu theo mã, tiêu đề và các tiêu chí khác ở [Tìm kiếm](search.md). Khi mở chi tiết, backend kiểm tra lại quyền và trạng thái của application.
- Admin, Lead và Pentester có nút **Xuất Excel** ở đầu trang (DEC-34). Tệp gồm đúng các báo cáo đang lọc mà người dùng xem được, theo thứ tự đang chọn, **không gồm bản nháp**, cùng mẫu 9 cột với tệp xuất theo [engagement](engagement-details.md). Khi đang lọc trạng thái Draft thì không có nút. Developer không có nút; gửi thẳng yêu cầu xuất nhận `403`. Mỗi lần xuất ghi nhật ký audit.
- Nếu có engagement được phép tạo báo cáo, chọn **Tạo Vulnerability** để mở hộp thoại. Hộp thoại có cùng các trường với form **Sửa báo cáo** (DEC-38): tiêu đề, engagement, mức độ, CVSS, tài sản bị ảnh hưởng, mô tả, chi tiết kỹ thuật, Proof of Concept, tác động, khuyến nghị và tags. Engagement đang hoạt động, tiêu đề, mức độ và mô tả là bắt buộc; các mục khác để trống được và bổ sung sau. Application được xác định từ engagement. Ảnh tải từ máy và tệp minh chứng thêm sau khi đã lưu bản nháp.
- Trong hộp thoại tạo, chọn một hoặc nhiều **Tags** có sẵn. Điền **Tên tag mới** để tạo và gắn tag khi lưu bản nháp. Tên tối đa 50 ký tự và tag trùng chính xác tên được dùng lại.
- Bấm nút đóng hoặc nhấn Esc để mở xác nhận. Chọn **Lưu bản nháp**, **Hủy bản nháp** hoặc **Tiếp tục chỉnh sửa**. Hủy sẽ bỏ nội dung chưa lưu và giữ nguyên trang danh sách. Lỗi khi lưu hiển thị trong hộp thoại để người dùng sửa tiếp.
