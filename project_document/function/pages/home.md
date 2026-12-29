# Trang chủ

**Đường dẫn đề xuất** `/` · **Use case** ADM-03, ADM-05, LEAD-01–03, PEN-01–02, DEV-01.

| Vai trò | Nội dung và thao tác |
|---|---|
| Admin | Xem tổng quan, mở chi tiết engagement và tạo application. |
| Lead | Xem tổng quan và mở chi tiết engagement theo membership. |
| Pentester | Xem tổng quan và mở chi tiết engagement theo membership. |
| Developer | Xem lỗ hổng được giao và chưa đóng, lỗ hổng đang trong đợt kiểm thử, các applications được cấp quyền và báo cáo đã công bố gần đây. Mở danh sách kết quả theo application hoặc bộ lọc «Giao cho tôi». |

## Bố cục cho nhóm nội bộ

- Trên cùng có hai tổng quan đặt cạnh nhau (màn hình hẹp thì xếp chồng). Bên trái là **Lỗ hổng đang trong đợt kiểm thử**: số báo cáo theo mức độ thuộc các engagement đang hoạt động và đang diễn ra, ở mọi trạng thái kể cả nháp và đã đóng, kèm số quá hạn trong các đợt đó. Engagement chưa có ngày kết thúc được tính là đang diễn ra.
- Bên phải là **Lỗ hổng chưa đóng**: số báo cáo theo mức độ có trạng thái khác Fixed và Won't fix, kể cả nháp, của mọi engagement, kèm số quá hạn.
- Mỗi con số trong hai tổng quan mở [Vulnerabilities](vulnerabilities.md) với đúng bộ lọc đó.
- Bên dưới theo thứ tự: **Quá hạn**, **Chờ retest**, **Critical + High**, **Engagement đang diễn ra** (DEC-30). Mỗi danh sách hiện tối đa 6 mục, có liên kết "Tất cả" tới danh sách đầy đủ; Quá hạn mở [Tìm kiếm](search.md) với bộ lọc quá hạn.
- **Critical + High** gồm báo cáo hai mức này chưa đóng, kể cả nháp, của mọi engagement. Bản nháp khác tìm ở [Vulnerabilities](vulnerabilities.md) với trạng thái Draft.
- Báo cáo trong mỗi danh sách sắp theo mức độ giảm dần, cùng mức thì hạn gần hơn trước, chưa có hạn xếp sau.

## Engagements cho nhóm nội bộ

- Danh sách tổng quan gồm tên engagement, mã application, ngày bắt đầu và liên kết vào chi tiết. Dùng [Engagements](engagements.md) trên thanh bên để mở danh sách đầy đủ.
- Tạo Vulnerability từ [trang Vulnerabilities](vulnerabilities.md) hoặc [chi tiết engagement](engagement-details.md).

## Công việc của Developer

- Trên cùng, bên trái là danh sách **Lỗ hổng được giao và chưa đóng**: tối đa 8 báo cáo giao cho mình có trạng thái khác Fixed và Won't fix. Liên kết "Xem tất cả" kèm tổng số mở [Tìm kiếm](search.md) với **Giao cho tôi** và **Chưa đóng**.
- Bên phải là tổng quan **Lỗ hổng đang trong đợt kiểm thử**: số báo cáo đã công bố theo mức độ thuộc các engagement đang diễn ra trong phạm vi, kể cả đã đóng, kèm số quá hạn. Developer không thấy và không được đếm nháp. Mỗi con số mở [Vulnerabilities](vulnerabilities.md) với engagement **Đang diễn ra**.
- Danh sách applications hiển thị mã, tên và liên kết vào chi tiết. Báo cáo gần đây và báo cáo được giao hiển thị mã, tiêu đề, application, mức độ, trạng thái và hạn nếu có. Các mục dẫn đến [Chi tiết Vulnerability](vulnerability-details.md) hoặc [Tìm kiếm](search.md) với bộ lọc đã chọn.
- Cả hai danh sách báo cáo sắp theo mức độ giảm dần (DEC-30). Lỗ hổng được giao và chưa đóng: cùng mức thì hạn gần hơn trước. Cập nhật gần đây: 8 báo cáo cập nhật mới nhất, hiển thị theo mức độ.
- Nếu tài khoản chưa được cấp quyền trên application nào, hiển thị trạng thái trống và hướng dẫn liên hệ Admin. Nếu đã có quyền nhưng chưa có báo cáo phù hợp, hiển thị trạng thái trống cho từng danh sách.
