# CryptoMinerDetector

Đồ án NT334 phát hiện dấu hiệu đào tiền mã hóa bằng thống kê lưu lượng IPv4/TCP và hỗ trợ truy vết tiến trình trên Windows. Giao diện hiển thị nhãn J48 theo nhóm lưu lượng và cảnh báo tiến trình dựa trên dấu hiệu CPU, GPU, tệp thực thi và kết nối mạng.

| Phiên bản | Phân tích PCAP ngoại tuyến | Bắt gói trực tiếp trên Windows |
| --- | --- | --- |
| **Rust** | Đọc PCAP/PCAPNG và chạy cây J48 đã nhúng trực tiếp trong `.exe` | Wireshark/TShark, Dumpcap và Npcap |
| **Python** | TShark trích xuất đặc trưng, Java/Weka 3.8.6 chạy tệp `traffic.model` | Wireshark/TShark, Dumpcap và Npcap |

## Chạy trên Windows

Chạy các lệnh trong **CMD tại thư mục gốc dự án** để ứng dụng tìm đúng thư mục `data`.

### Rust

Mở bản dựng tại `app\crypto_miner_detector.exe`. Phân tích PCAP ngoại tuyến trên bản Rust hoạt động trực tiếp từ tệp thực thi. Cài Wireshark kèm Npcap nếu cần chọn card mạng và bắt gói.

```cmd
app\crypto_miner_detector.exe
app\crypto_miner_detector.exe --analyze-pcap "data\pcaps\cgminer.g0.pcapng"
```

Tải bản ghi mẫu từ NESFIT hoặc thay đường dẫn mẫu bằng PCAP/PCAPNG có trên máy. [PCAP gốc từ NESFIT](https://github.com/nesfit/DI-cryptominingdetection/tree/master/PCAPs) Các lệnh dòng lệnh khác gồm `--headless` để giám sát tiến trình, `--inspect-pid <PID>` để tra snapshot và `--review-logs` để tóm tắt nhật ký. Dùng `--help` để xem cú pháp.

Để biên dịch lại, chuẩn bị bộ công cụ Rust và trình liên kết phù hợp với mục tiêu Windows.

```cmd
cargo build --release --locked --manifest-path rust\Cargo.toml
rust\target\release\crypto_miner_detector.exe
```

### Python

```cmd
py -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe ui.py
```

Để chỉ giám sát tiến trình trong dòng lệnh, chạy `.venv\Scripts\python.exe main.py`. Để phân tích lưu lượng, cài Wireshark/TShark và Java, rồi chuẩn bị Weka và tệp mô hình. [Dựng và kiểm tra mô hình](#dựng-và-kiểm-tra-mô-hình)

Trên Ubuntu/Debian có môi trường desktop, bản Python dùng các gói `python3-venv`, `python3-tk`, `tshark` và Java. Tạo môi trường bằng `python3 -m venv .venv`, rồi dùng `.venv/bin/python` với các lệnh tương ứng. Bắt gói cần quyền sử dụng Dumpcap. Kịch bản GPU, truy vết NTFS và kiểm thử tích hợp trong đồ án tập trung vào Windows.

## Giám sát, phân tích và truy vết

1. Trong **Giám sát**, chọn card mạng rồi bấm **Bắt đầu giám sát**. Ứng dụng lấy mẫu tiến trình đồng thời với bắt gói. **Hiện Traffic** mở cửa sổ xem gói trực tiếp.
2. Bấm **Dừng** để kết thúc cả hai phần, đóng PCAPNG và phân tích lưu lượng. Tệp nằm ở `data/pcaps/`. Kết quả J48 và thông tin PID tìm được được ghi vào chú thích PCAPNG.
3. Mở **Lưu lượng PCAP** trên Rust hoặc **Kết quả → Lưu lượng PCAP** trên Python. Cột **PID / Tiến trình** hiển thị ứng viên đối chiếu. Chọn một dòng để xem tám đặc trưng, TCP stream, SYN đầu tiên, tên miền quan sát từ TLS SNI hoặc HTTP Host và dấu hiệu Stratum.
4. **Mở PCAP…** phân tích bản ghi ngoại tuyến. Hai bản đọc lại PID đã lưu bởi Python hoặc Rust. Với tệp mang tên `session_*` hoặc `traffic_*` trong `data/pcaps/`, ứng dụng có thể bổ sung kết quả từ `data/system_events.jsonl` dựa trên cả hai cặp IP–cổng và thời điểm quan sát. Dòng thiếu dữ liệu hiển thị **Chưa đối chiếu được**.
5. Trong **Kết quả Tiến trình**, mở **Truy vết** để xem đường dẫn tệp, PID cha, thông tin nguồn tải từ `Zone.Identifier` và kết nối tại lúc cảnh báo nếu các dữ liệu này có sẵn.

J48 phân loại `miner` hoặc `notminer` theo bộ ba **IP nguồn, IP đích, cổng đích**. Mỗi dòng tổng hợp tám đặc trưng `ackpush_ratio`, `bpp`, `ppf`, `ppm`, `request_ratio`, `syn_ratio`, `rst_ratio`, `fin_ratio`. Cặp thông điệp `mining.notify` và `mining.submit` theo hai chiều là bằng chứng giao thức được hiển thị cạnh nhãn mô hình. TLS và các thông điệp chia qua nhiều gói có thể làm giảm bằng chứng quan sát được.

### Điểm cảnh báo tiến trình

Điểm 0–3 cho biết đã quan sát được bao nhiêu nhóm dấu hiệu trên cùng một lần chạy tiến trình. Mỗi nhóm đóng góp tối đa một điểm.

| Nhóm | Ví dụ dấu hiệu |
|---|---|
| Tính toán | Tải CPU hoặc GPU cao qua nhiều mẫu |
| Kết nối | Cổng đầu xa thuộc danh sách cổng pool hoặc kết nối lặp lại đến cùng IP công khai |
| Nhận dạng hoặc cấu hình | Tên miner đã biết, URI Stratum, tên miền pool hoặc tổ hợp tham số pool và ví/thuật toán |

Khi có cảnh báo, 0–1 nhóm là **LOW**, 2 nhóm là **MEDIUM** (xem thêm bằng chứng), 3 nhóm là **HIGH** (ưu tiên kiểm tra trước). Đường dẫn tệp tạm và kết quả MalwareBazaar cung cấp ngữ cảnh, đóng góp 0 điểm. Tiến trình không có dấu hiệu sẽ không sinh cảnh báo.

Trong bảng kết quả Windows quan sát ngày 09/12/2026, game TFT đạt tối đa 2/3 và XMRig đạt 3/3. Một miner đổi tên, đọc cấu hình từ tệp và chỉ lộ hành vi tính toán cùng kết nối cũng có thể đạt 2/3. Mở **Truy vết** để đọc dấu hiệu của từng PID. Nhãn J48 đánh giá lưu lượng mạng riêng.

## Dựng và kiểm tra mô hình

- Đặt `wekaready_miners.csv` và `wekaready_notminers.csv` trong `weka-data/`. [Bộ dữ liệu NESFIT](https://github.com/nesfit/DI-cryptominingdetection/tree/master/WEKA-CSV)
- Đặt hai tệp JAR trong `weka-jars/`. [Weka 3.8.6](https://repo.maven.apache.org/maven2/nz/ac/waikato/cms/weka/weka-stable/3.8.6/weka-stable-3.8.6.jar) · [Bounce 0.18](https://repo.maven.apache.org/maven2/nz/ac/waikato/cms/weka/thirdparty/bounce/0.18/bounce-0.18.jar)

```cmd
if not exist data mkdir data
.venv\Scripts\python.exe traffic_forensics.py weka-data weka-jars
.venv\Scripts\python.exe mining_model.py train weka-data weka-jars data\traffic.model
```

Lệnh `traffic_forensics.py` đánh giá J48 qua kiểm định chéo phân tầng 5 fold, seed 1, với `ClassBalancer` và `-M 100`. Lệnh `train` tạo mô hình triển khai từ toàn bộ dữ liệu. Khi đổi mô hình, dùng JDK 17 trở lên để xuất lại cây, biên dịch bản Rust và dùng tệp thực thi mới để đối chiếu dự đoán trên cùng CSV.

```cmd
java -cp "weka-jars/*" rust\ExportTrafficModel.java data\traffic.model rust\src\traffic_model.rs
cargo build --release --locked --manifest-path rust\Cargo.toml
.venv\Scripts\python.exe extract_features.py "data\pcaps\cgminer.g0.pcapng" > data\features.csv
.venv\Scripts\python.exe mining_model.py predict data\features.csv weka-jars data\traffic.model --output data\predictions_python.csv
rust\target\release\crypto_miner_detector.exe --predict-features data\features.csv > data\predictions_rust.csv
```

Dòng SHA-256 đầu `rust/src/traffic_model.rs` nhận diện tệp Weka đã dùng để xuất cây. Sau mỗi lần thay tệp mô hình, đối chiếu nhãn trên cùng bộ đặc trưng trước khi đóng gói bản Rust mới.

## Kiểm thử và kết quả

```cmd
.venv\Scripts\python.exe -B -m unittest discover -v
cargo build --release --locked --manifest-path rust\Cargo.toml
cargo test --release --locked --manifest-path rust\Cargo.toml -- --include-ignored
```

Bài tích hợp Rust dùng Npcap Loopback và tạo dữ liệu kiểm thử cục bộ. Trên bản làm việc kiểm tra ngày 09/12/2026, 12 bài kiểm thử Python đạt. Bài tích hợp Rust đã xác nhận PCAPNG có thể đọc lại cùng PID sau khi dừng.

| Bản ghi đã kiểm tra | Số bộ ba IPv4/TCP | Dự đoán `miner` | Dự đoán `notminer` |
| --- | ---: | ---: | ---: |
| 13 tệp PCAPNG gốc của NESFIT | 7.288 | 829 | 6.459 |

Python và Rust khớp cả tám đặc trưng và nhãn dự đoán trên từng bộ ba trong từng tệp. Đây là phép đối chiếu hai bản triển khai. Khi kiểm định chéo 5 phần trên CSV có nhãn NESFIT, recall đạt 90,11% và precision đạt 11,74%.

## Nhật ký và quyền riêng tư

- `data/system_events.jsonl` lưu snapshot tiến trình và kết nối. `data/alerts.jsonl` lưu cảnh báo. `data/pcaps/` chứa bản ghi bắt gói. Repo loại trừ các tệp này khỏi Git.
- Ứng dụng lưu mã dấu hiệu khi kiểm tra tham số khởi chạy. PCAPNG có thể chứa payload mạng và chú thích có PID, tên tiến trình.
- Tra cứu MalwareBazaar là tùy chọn. Trong CMD, đặt `MALWAREBAZAAR_AUTH_KEY` trước khi chạy nếu muốn bật tính năng. Yêu cầu tra cứu gửi mã SHA-256 của tệp.
