# CryptoMinerDetector

Công cụ phát hiện hoạt động đào tiền mã hóa trái phép (*cryptojacking*) kết hợp **giám sát hành vi tiến trình thời gian thực (Host-based Rule Engine & Behavioral Synergy)** và **phân tích lưu lượng mạng (Live Packet Sniffing, Deep Packet Inspection & Cây quyết định J48)**.

Dự án bao gồm 2 phiên bản hoạt động đồng nhất về tập luật và mô hình:
- **Bản Native Windows (`CryptoMinerDetector/` - Rust)**: Đóng gói thành 1 file thực thi `.exe` độc lập, tích hợp sẵn giao diện Desktop (`eframe`/`egui`), Win32 Socket/GPU collector và bộ phân loại luồng mạng J48 + TLS SNI/Stratum DPI thuần Rust (không cần cài Python hay Java/Weka).
- **Bản Python Đa nền tảng (Thư mục gốc `/`)**: Phù hợp để chạy trên **Linux** (CLI/GUI) hoặc huấn luyện lại mô hình Weka J48 từ bộ dữ liệu CSV/ARFF.

---

## 1. Cơ chế Phát hiện

### A. Giám sát hành vi tiến trình & Tập luật phân tầng (Chu kỳ 3 giây)
Hệ thống chấm điểm rủi ro (`0 - 100`) dựa trên các dấu hiệu tĩnh và hành vi kéo dài theo chuỗi mẫu (`streaks`), tự động cập nhật nhật ký quản trị tại chỗ theo thời gian thực (chỉ sinh dòng log mới khi điểm số của tiến trình thay đổi):

| Mã luật (`rule_id`) | Điểm | Điều kiện kích hoạt |
| :--- | :---: | :--- |
| `MINER_PROCESS_NAME` | **+60** | Tên tiến trình trùng khớp với các công cụ đào coin phổ biến (`xmrig`, `srbminer-multi`, `krig-miner`, `nbminer`, `lolminer`, `teamredminer`, `gminer`, `t-rex`, `forge`, `rgminer`, `excavator`, `bzminer`, `rigel`...). |
| `THREAT_INTEL_HASH_MATCH` | **+60** | Mã băm SHA-256 của tệp thực thi trùng khớp mẫu mã độc đã biết trên **MalwareBazaar** (chạy nền khi cấu hình `MALWAREBAZAAR_AUTH_KEY`). |
| `MINING_STRATUM_COMMAND_LINE` | **+40** | Tham số dòng lệnh chứa tiền tố `stratum://`, `stratum+tcp://`, `stratum+ssl://`, `stratum2+tcp://`... hoặc tên miền mặc định của các mỏ đào lớn (**Kryptex**, **NiceHash**, **Binance Pool**, **EMCD**, **AntPool**, **Mining-Dutch**, **Braiins Pool / SlushPool**). |
| `MINING_POOL_PORT` | **+30** | Tiến trình có kết nối mạng đang hoạt động tới danh sách 59 cổng TCP/SSL mặc định của các mining pool (`3333`, `4444`, `5555`, `7019..7049`, `8019..8049`, `8888`, `9200`, `14444`, `33443`, `55555`...). |
| `SUSTAINED_HIGH_CPU` | **+25** | Tiến trình chiếm $\ge 80\%$ CPU liên tiếp trong $\ge 5$ mẫu (~15 giây). |
| `BEHAVIORAL_COMPUTE_AND_NETWORK_SYNERGY` | **+25** | **Cộng hưởng hành vi**: Kích hoạt khi tiến trình đồng thời vừa ngốn tài nguyên tính toán kéo dài (CPU hoặc GPU) vừa duy trì kết nối mạng ra ngoài / cổng pool. Giúp bắt giữ các miner ngụy trang tên file, giấu tham số và bọc TLS/SSL. |
| `MINING_CLI_FLAG_COMBINATION` | **+20** | Tham số khởi chạy chứa tổ hợp cờ định cấu hình pool (`--pool`, `-o`, `--url`, `--stratum`) đi kèm cờ ví hoặc thuật toán (`--wallet`, `-u`, `--user`, `--algorithm`, `--algo`). |
| `SUSTAINED_PROCESS_CPU_WHILE_SYSTEM_IDLE` | **+20** | Tiến trình chiếm $\ge 20\%$ CPU trong khi tổng tải toàn hệ thống $\le 20\%$ liên tiếp trong $\ge 10$ mẫu (~30 giây). |
| `SUSTAINED_GPU_ENGINE_ACTIVITY` | **+20** | Tiến trình sử dụng $\ge 60\%$ GPU Engine (`Compute` / `3D`) liên tiếp trong $\ge 10$ mẫu (~30 giây). |
| `EXECUTABLE_IN_USER_TEMP_LOCATION` | **+15** | Tệp thực thi chạy từ các thư mục tạm (`AppData\Local\Temp`, `AppData\Roaming`, `Windows\Temp`, `Users\Public`). |
| `PERSISTENT_EXTERNAL_CONNECTION` | **+15** | Tiến trình giữ kết nối `ESTABLISHED` tới cùng một IP Public liên tiếp trong $\ge 10$ mẫu (~30 giây). |

- **Phân loại mức độ cảnh báo**:
  - `score >= 60`: **HIGH**
  - `25 <= score < 60`: **MEDIUM**
  - `score < 25`: **LOW**

### B. Bắt gói trực tiếp (Live Traffic Sniffer) & Phân tích luồng mạng J48
- **Live Traffic Sniffer (Theo yêu cầu)**: Chỉ bắt đầu thu gói khi người vận hành bấm **Hiện Traffic**. Tự động áp dụng bộ lọc BPF chỉ thu gói tin Unicast của chính máy đang chạy (`(host <local_ip>) and not broadcast and not multicast`) ở chế độ non-promiscuous (`-p`). Khi tắt, cho phép tùy chọn lưu hoặc hủy file `.pcapng`.
- **Phân loại J48 & DPI**: Trích xuất 8 đặc trưng luồng IPv4/TCP theo bộ ba `(src, dst, dport)` (`ackpush_ratio, bpp, ppf, ppm, request_ratio, syn_ratio, rst_ratio, fin_ratio`), phân loại `miner`/`notminer` bằng cây quyết định **J48**, đồng thời trích xuất tên miền từ **TLS ClientHello SNI / HTTP Host**, kiểm tra cặp lệnh **`mining.notify` & `mining.submit`** ngược chiều và ánh xạ ngược về **PID**.

---

## 2. Chạy trực tiếp trên Windows (Bản `.exe` / Rust Native)

Trên Windows, bạn có thể chạy trực tiếp file `.exe` của bản Rust mà không cần cài đặt Python hay Java.

### Yêu cầu trên Windows
- Cài đặt **Wireshark / Npcap** (để hỗ trợ tính năng *Hiện Traffic* bắt gói trực tiếp qua card mạng).

### Cách 1: Chạy trực tiếp file `.exe` đã biên dịch
Chạy thẳng file thực thi tại:
```cmd
CryptoMinerDetector\target\release\crypto_miner_detector.exe
```
Hoặc sử dụng các chế độ dòng lệnh (CLI) tích hợp sẵn trong cùng file `.exe`:
```cmd
:: Chạy giám sát trên giao diện Console (Headless)
crypto_miner_detector.exe --headless

:: Phân tích trực tiếp file PCAP/PCAPNG bằng J48 + DPI (xuất CSV)
crypto_miner_detector.exe --analyze-pcap traffic.pcapng

:: Tra cứu thông tin chi tiết một PID từ snapshot gần nhất
crypto_miner_detector.exe --inspect-pid 1234

:: Kiểm tra tính toàn vẹn và thống kê nhật ký JSONL
crypto_miner_detector.exe --review-logs
```

### Cách 2: Tự biên dịch từ mã nguồn Rust
Nếu muốn tự build lại file `.exe` từ thư mục `CryptoMinerDetector`:
```cmd
cd CryptoMinerDetector
cargo run --release
```

---

## 3. Cài đặt và Chạy trên Linux (Bản Python)

Trên Linux, sử dụng bộ mã nguồn Python ở thư mục gốc của dự án để giám sát tiến trình, kết nối mạng và phân tích lưu lượng PCAP.

### Bước 1: Cài đặt các gói phụ thuộc trên Linux
Cài đặt Python 3 (`venv`, `tkinter`), `tshark` (Wireshark CLI) và Java (OpenJDK - nếu dùng mô hình Weka J48):

```bash
# Ubuntu / Debian
sudo apt update
sudo apt install -y python3 python3-venv python3-pip python3-tk tshark default-jre

# Cho phép người dùng hiện tại bắt gói tin bằng tshark/dumpcap không cần root (tùy chọn)
sudo dpkg-reconfigure wireshark-common
sudo usermod -aG wireshark $USER
```

### Bước 2: Tạo môi trường ảo và cài đặt thư viện Python
```bash
git clone https://github.com/HoHuy1503/NT334_CryptoMinerDetector.git
cd NT334_CryptoMinerDetector

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Bước 3: Khởi chạy trên Linux

1. **Chạy giám sát trên Terminal (Headless / Server Linux không có GUI)**:
   ```bash
   python3 main.py
   ```
   *(Nhấn `Ctrl+C` để dừng giám sát. Nhật ký được lưu tại `data/system_events.jsonl` và `data/alerts.jsonl`).*

2. **Chạy giao diện Desktop (Trên Linux Desktop có X11/Wayland)**:
   ```bash
   python3 ui.py
   ```

3. **Huấn luyện và chạy phân tích lưu lượng PCAP với Weka J48 trên Linux**:
   Đặt `wekaready_miners.csv` và `wekaready_notminers.csv` từ [NESFIT WEKA-CSV](https://github.com/nesfit/DI-cryptominingdetection/tree/master/WEKA-CSV) vào thư mục `weka-data/`, cùng `weka-stable-3.8.6.jar` và `bounce-0.18.jar` vào thư mục `weka-jars/`:
   ```bash
   mkdir -p data
   # Huấn luyện mô hình J48
   python3 mining_model.py train weka-data weka-jars data/traffic.model

   # Trích xuất 8 đặc trưng từ file PCAP và dự đoán bằng mô hình J48
   python3 extract_features.py capture.pcapng > data/features.csv
   python3 mining_model.py predict data/features.csv weka-jars data/traffic.model --output data/predictions.csv
   ```

---

## 4. Tích hợp MalwareBazaar Threat Intelligence (Tùy chọn)

Chương trình hỗ trợ gửi mã băm **SHA-256** của tệp thực thi bị cảnh báo lên MalwareBazaar để kiểm tra danh tiếng mã độc (chỉ gửi chuỗi hash SHA-256, không tải tệp lên):

- **Trên Windows (CMD)**:
  ```cmd
  set MALWAREBAZAAR_AUTH_KEY=YOUR_API_KEY
  CryptoMinerDetector\target\release\crypto_miner_detector.exe
  ```
- **Trên Linux (Bash)**:
  ```bash
  export MALWAREBAZAAR_AUTH_KEY="YOUR_API_KEY"
  python3 main.py
  ```

---

## 5. Dữ liệu & Quyền riêng tư

- Toàn bộ nhật ký hệ thống (`data/system_events.jsonl`), cảnh báo (`data/alerts.jsonl`) và các bản ghi gói tin (`*.pcapng`) được lưu cục bộ và đã được cấu hình loại trừ khỏi Git trong `.gitignore`.
- Khi kiểm tra tham số dòng lệnh (`cmdline`), chương trình chỉ lưu lại nhãn chỉ báo (`STRATUM_POOL_URI`, `KNOWN_MINING_POOL_DOMAIN`, `MINER_CLI_FLAGS`), không ghi toàn bộ chuỗi tham số thô vào nhật ký để tránh làm lộ khóa bí mật hoặc token của hệ thống.
