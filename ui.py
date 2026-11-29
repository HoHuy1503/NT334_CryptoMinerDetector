"""Desktop interface for CryptoMinerDetector."""
import os
from pathlib import Path
import queue
import shutil
import tempfile
import threading
from datetime import datetime
import tkinter as tk
from tkinter import filedialog, font, messagebox, ttk

from detection.trace import trace_text
import live_capture
from pcap_panel import CapturePanel, ROOT, analyze
import main as monitor


DISPLAY_TIME_FORMAT = "%d/%m/%Y %H:%M:%S"


def display_time(value):
    try:
        return datetime.fromisoformat(value).strftime(DISPLAY_TIME_FORMAT)
    except (TypeError, ValueError):
        return ""


class DetectorApp:
    def __init__(self, root):
        self.root = root
        self.root.title("CryptoMinerDetector")
        self.root.geometry("1060x720")
        self.root.minsize(820, 560)
        self.events = queue.Queue()
        self.stop_event = None
        self.worker = None
        self.traffic_stop_event = None
        self.traffic_worker = None
        self.traffic_window = None
        self.traffic_table = None
        self.traffic_status_var = None
        self.traffic_packet_count = 0
        self.traffic_temp_pcap = None
        self.alert_count = 0
        self.alert_stats = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        self.process_rows = {}
        self.log_marks = {}
        self.active_sort = None
        self.sort_state = {}

        style = ttk.Style()
        if "vista" in style.theme_names():
            style.theme_use("vista")

        for name in ("TkDefaultFont", "TkTextFont", "TkMenuFont", "TkHeadingFont"):
            font.nametofont(name).configure(family="Segoe UI", size=12)
        root.option_add("*TCombobox*Listbox.font", "TkTextFont")
        for widget in ("TButton", "TLabel", "TNotebook.Tab", "TLabelframe.Label", "TCombobox", "Treeview"):
            style.configure(widget, font="TkDefaultFont")
        style.configure("Treeview.Heading", font="TkHeadingFont")
        style.configure("Treeview", rowheight=font.nametofont("TkDefaultFont").metrics("linespace") + 8)

        header = ttk.Frame(root, padding=(16, 14))
        header.pack(fill="x")
        ttk.Label(header, text="CryptoMinerDetector", font=("Segoe UI", 21, "bold")).pack(anchor="w")
        ttk.Label(header, text="Giám sát hành vi tiến trình, CPU, GPU và kết nối mạng", font=("Segoe UI", 12)).pack(anchor="w", pady=(3, 0))

        self.tabs = ttk.Notebook(root)
        self.tabs.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        self.monitor_tab = ttk.Frame(self.tabs, padding=8)
        self.results_tab = ttk.Frame(self.tabs, padding=8)
        self.tabs.add(self.monitor_tab, text="Giám sát")
        self.tabs.add(self.results_tab, text="Kết quả")

        controls = ttk.Frame(self.monitor_tab, padding=(8, 4))
        controls.pack(fill="x")
        self.adapter = ttk.Combobox(controls, width=26, state="readonly", font="TkTextFont")
        self.adapter.pack(side="left", padx=4)
        self.interface_ids = {}
        self.adapter.set("Đang tải card mạng…")
        self.start_button = ttk.Button(controls, text="Bắt đầu giám sát",
                                       command=self.start_monitor)
        self.start_button.pack(side="left")
        self.stop_button = ttk.Button(controls, text="Dừng", command=self.stop_monitor, state="disabled")
        self.stop_button.pack(side="left", padx=(8, 0))
        self.traffic_button = ttk.Button(controls, text="Hiện Traffic",
                                         command=self.toggle_traffic, state="disabled")
        self.traffic_button.pack(side="left", padx=(8, 0))
        self.status_var = tk.StringVar(value="Đang dừng")
        ttk.Label(controls, textvariable=self.status_var).pack(side="left", padx=16)

        summary = ttk.LabelFrame(self.monitor_tab, text="Trạng thái máy", padding=10)
        summary.pack(fill="x", padx=8, pady=(8, 10))
        self.summary_var = tk.StringVar(value="Chưa có dữ liệu giám sát.")
        ttk.Label(summary, textvariable=self.summary_var).pack(anchor="w")

        log_frame = ttk.LabelFrame(self.monitor_tab, text="Nhật ký quản trị (cập nhật tại chỗ, chỉ thêm dòng khi đổi điểm)", padding=8)
        log_frame.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.log = tk.Text(log_frame, height=12, wrap="none", state="disabled", font=("Consolas", 11))
        log_scroll_y = ttk.Scrollbar(log_frame, orient="vertical", command=self.log.yview)
        log_scroll_x = ttk.Scrollbar(log_frame, orient="horizontal", command=self.log.xview)
        self.log.configure(yscrollcommand=log_scroll_y.set, xscrollcommand=log_scroll_x.set)
        log_scroll_y.pack(side="right", fill="y")
        log_scroll_x.pack(side="bottom", fill="x")
        self.log.pack(side="left", fill="both", expand=True)

        views = ttk.Notebook(self.results_tab)
        views.pack(fill="both", expand=True)
        processes = ttk.Frame(views)
        views.add(processes, text="Tiến trình")
        self.capture_panel = CapturePanel(views)
        views.add(self.capture_panel, text="Lưu lượng PCAP")

        stats_frame = ttk.LabelFrame(processes, text="Thống kê theo tiến trình", padding=8)
        stats_frame.pack(fill="x", pady=(0, 8))
        self.stats_var = tk.StringVar(value="Sự kiện cảnh báo: 0  |  Tiến trình: 0  |  Mức cao: 0  |  Trung bình: 0  |  Thấp: 0")
        ttk.Label(stats_frame, textvariable=self.stats_var).pack(anchor="w")

        alerts_frame = ttk.LabelFrame(processes, text="Tổng hợp kết quả phát hiện", padding=8)
        alerts_frame.pack(fill="both", expand=True)
        cols = ("process", "pid", "severity", "score", "count", "first_seen", "last_seen", "indicators")
        self.alerts = ttk.Treeview(alerts_frame, columns=cols, show="headings", height=14)
        for col, title, width in [("process", "Tiến trình", 145), ("pid", "PID", 65),
                                  ("severity", "Mức cao nhất", 95), ("score", "Điểm cao nhất", 95),
                                  ("count", "Số lần", 65), ("first_seen", "Phát hiện đầu", 145),
                                  ("last_seen", "Gần nhất", 145), ("indicators", "Dấu hiệu đã gặp", 310)]:
            self.alerts.heading(col, text=title, command=lambda column=col: self.sort_by(column))
            self.alerts.column(col, width=width, anchor="w")
        scroll = ttk.Scrollbar(alerts_frame, orient="vertical", command=self.alerts.yview)
        self.alerts.configure(yscrollcommand=scroll.set)
        self.alerts.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.alerts.bind("<Double-Button-1>", self.open_process_folder)
        self.alerts.bind("<Button-3>", self.show_alert_context_menu)
        self.alert_context_menu = tk.Menu(root, tearoff=False)
        self.alert_context_menu.add_command(label="Xem truy vết", command=self.show_trace)
        self.alert_context_menu.add_command(label="Copy tên tiến trình", command=self.copy_selected_process_name)
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self.root.after(50, self.process_events)
        self.root.after_idle(self.load_interfaces)

    def load_interfaces(self):
        def load():
            try:
                choices = live_capture.interface_names(live_capture.interfaces())
            except (OSError, live_capture.subprocess.SubprocessError):
                choices = {}
            self.events.put(("interfaces", choices))

        threading.Thread(target=load, daemon=True).start()

    def append_log(self, message):
        self.log.configure(state="normal")
        timestamp = datetime.now().astimezone().strftime("%H:%M:%S")
        self.log.insert("end", f"[{timestamp}] {message}\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def upsert_alert_log(self, identity, alert, prev_score, score_changed, samples):
        """Admin-style concise log: update existing line in-place if score unchanged; append new line only when score changes."""
        self.log.configure(state="normal")
        now_str = datetime.now().astimezone().strftime("%H:%M:%S")
        sev = alert.get("severity", "low").upper()
        pid = alert.get("pid")
        name = alert.get("process_name", "unknown")
        score = alert.get("score", 0)
        rules = ",".join(item.get("rule_id", "") for item in alert.get("indicators", []))
        if prev_score is None:
            score_str = f"score={score}"
            tag = "NEW"
        elif score_changed:
            delta = score - prev_score
            sign = "+" if delta >= 0 else ""
            score_str = f"score={prev_score}->{score} ({sign}{delta})"
            tag = "CHG"
        else:
            score_str = f"score={score}"
            tag = "TRK"
        line_text = f"[{now_str}] [{sev:<6}] [{tag}] PID={pid:<6} {name:<18} | {score_str:<18} | n={samples:<3} | {rules}"

        mark_pair = self.log_marks.get(identity)
        if not score_changed and mark_pair is not None:
            start_mark, end_mark = mark_pair
            try:
                start_idx = self.log.index(start_mark)
                end_idx = self.log.index(end_mark)
                self.log.delete(start_idx, end_idx)
                self.log.insert(start_idx, line_text)
                self.log.mark_set(start_mark, start_idx)
                self.log.mark_set(end_mark, f"{start_idx} + {len(line_text)} chars")
                self.log.mark_gravity(start_mark, "left")
                self.log.mark_gravity(end_mark, "right")
                self.log.configure(state="disabled")
                return
            except tk.TclError:
                pass

        # New process or score changed -> append a new line and track its marks
        insert_pos = self.log.index("end-1c")
        self.log.insert("end", line_text + "\n")
        start_mark = f"proc_start_{ abs(hash(identity)) }_{samples}_{score}"
        end_mark = f"proc_end_{ abs(hash(identity)) }_{samples}_{score}"
        self.log.mark_set(start_mark, insert_pos)
        self.log.mark_set(end_mark, f"{insert_pos} + {len(line_text)} chars")
        self.log.mark_gravity(start_mark, "left")
        self.log.mark_gravity(end_mark, "right")
        self.log_marks[identity] = (start_mark, end_mark)
        self.log.see("end")
        self.log.configure(state="disabled")

    def toggle_traffic(self):
        if self.traffic_worker and self.traffic_worker.is_alive():
            self.stop_traffic_sniff()
        else:
            self.start_traffic_sniff()

    def start_traffic_sniff(self):
        adapter = self.adapter.get()
        interface = self.interface_ids.get(adapter)
        if not interface:
            messagebox.showwarning(
                "Card mạng",
                "Chưa có card mạng để bắt gói tin. Kiểm tra Npcap/Wireshark rồi thử lại.",
                parent=self.root,
            )
            return

        if self.traffic_window is None or not self.traffic_window.winfo_exists():
            self._create_traffic_window(adapter)
        else:
            self.traffic_window.deiconify()
            self.traffic_window.lift()
            if self.traffic_table is not None:
                self.traffic_table.delete(*self.traffic_table.get_children())

        self.traffic_packet_count = 0
        self.traffic_stop_event = threading.Event()
        temp_dir = ROOT / "data" / "pcaps"
        temp_dir.mkdir(parents=True, exist_ok=True)
        self.traffic_temp_pcap = temp_dir / datetime.now().strftime("live_sniff_%Y%m%d_%H%M%S_%f.pcapng")

        bpf = live_capture.local_host_capture_filter(adapter)
        self.traffic_button.configure(text="Tắt Traffic")
        self.adapter.configure(state="disabled")
        if self.traffic_status_var is not None:
            self.traffic_status_var.set(f"Đang bắt gói của máy trên {adapter} [{bpf}]… (0 gói)")
        self.append_log(f"[SNIFF:ON] interface='{adapter}' filter='{bpf}'")

        def on_packet(pkt):
            self.events.put(("traffic_packet", pkt))

        def on_done(pcap_path, since, error_message):
            self.events.put(("traffic_done", (pcap_path, since, error_message)))

        self.traffic_worker = threading.Thread(
            target=live_capture.sniff_live,
            args=(interface, self.traffic_temp_pcap, self.traffic_stop_event, on_packet, on_done, adapter),
            name="live-traffic-sniffer",
            daemon=True,
        )
        self.traffic_worker.start()

    def _create_traffic_window(self, adapter):
        win = tk.Toplevel(self.root)
        win.title(f"Live Traffic Sniffer - {adapter}")
        win.geometry("980x540")
        win.minsize(720, 400)

        top_bar = ttk.Frame(win, padding=(10, 8))
        top_bar.pack(fill="x")
        self.traffic_status_var = tk.StringVar(value=f"Chuẩn bị bắt gói trên {adapter}…")
        ttk.Label(top_bar, textvariable=self.traffic_status_var).pack(side="left")
        ttk.Button(top_bar, text="Dừng & Lưu PCAP…", command=self.stop_traffic_sniff).pack(side="right")

        table_frame = ttk.Frame(win, padding=(10, 0, 10, 10))
        table_frame.pack(fill="both", expand=True)
        cols = ("no", "time", "src", "dst", "proto", "len", "info")
        self.traffic_table = ttk.Treeview(table_frame, columns=cols, show="headings", height=18)
        spec = [
            ("no", "No.", 65),
            ("time", "Time (s)", 85),
            ("src", "Source", 185),
            ("dst", "Destination", 185),
            ("proto", "Protocol", 85),
            ("len", "Length", 75),
            ("info", "Info", 280),
        ]
        for col, title, width in spec:
            self.traffic_table.heading(col, text=title)
            self.traffic_table.column(col, width=width, anchor="w")
        yscroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.traffic_table.yview)
        xscroll = ttk.Scrollbar(table_frame, orient="horizontal", command=self.traffic_table.xview)
        self.traffic_table.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)
        yscroll.pack(side="right", fill="y")
        xscroll.pack(side="bottom", fill="x")
        self.traffic_table.pack(side="left", fill="both", expand=True)

        win.protocol("WM_DELETE_WINDOW", self._on_traffic_window_close)
        self.traffic_window = win

    def _on_traffic_window_close(self):
        if self.traffic_worker and self.traffic_worker.is_alive():
            self.stop_traffic_sniff(close_window=True)
        elif self.traffic_window and self.traffic_window.winfo_exists():
            self.traffic_window.destroy()

    def stop_traffic_sniff(self, close_window=False):
        self._close_traffic_after_stop = close_window
        if self.traffic_stop_event and not self.traffic_stop_event.is_set():
            if self.traffic_status_var is not None:
                self.traffic_status_var.set("Đang dừng bắt gói…")
            self.traffic_stop_event.set()

    def _handle_traffic_stopped(self, pcap_path, since, error_message):
        self.traffic_button.configure(text="Hiện Traffic")
        if not (self.worker and self.worker.is_alive()):
            self.adapter.configure(state="readonly")
        if error_message:
            self.append_log(f"[SNIFF:ERR] {error_message}")
        else:
            self.append_log(f"[SNIFF:OFF] packets={self.traffic_packet_count}")
        if self.traffic_status_var is not None:
            self.traffic_status_var.set(f"Đã dừng bắt gói ({self.traffic_packet_count} gói).")

        close_after = getattr(self, "_close_traffic_after_stop", False)
        self._close_traffic_after_stop = False

        if pcap_path and Path(pcap_path).is_file() and Path(pcap_path).stat().st_size > 0:
            parent_win = self.traffic_window if (self.traffic_window and self.traffic_window.winfo_exists()) else self.root
            want_save = messagebox.askyesno(
                "Lưu file PCAP",
                f"Đã bắt được {self.traffic_packet_count} gói tin.\nBạn có muốn lưu file PCAP này không?",
                parent=parent_win,
            )
            if want_save:
                default_name = datetime.now().strftime("traffic_%Y%m%d_%H%M%S.pcapng")
                dest = filedialog.asksaveasfilename(
                    parent=parent_win,
                    title="Lưu bản ghi PCAPNG",
                    initialdir=str(ROOT / "data" / "pcaps"),
                    initialfile=default_name,
                    defaultextension=".pcapng",
                    filetypes=[("PCAPNG", "*.pcapng"), ("PCAP", "*.pcap"), ("All Files", "*.*")],
                )
                if dest:
                    dest_path = Path(dest)
                    try:
                        if dest_path.resolve() != Path(pcap_path).resolve():
                            shutil.move(str(pcap_path), str(dest_path))
                        self.append_log(f"[PCAP:SAVED] {dest_path}")
                        self._analyze_saved_pcap(dest_path, since)
                    except OSError as exc:
                        messagebox.showerror("Lỗi lưu PCAP", str(exc), parent=parent_win)
                else:
                    Path(pcap_path).unlink(missing_ok=True)
                    self.append_log("[PCAP:DISCARDED] Đã hủy lưu file.")
            else:
                Path(pcap_path).unlink(missing_ok=True)
                self.append_log("[PCAP:DISCARDED] Không lưu file PCAP.")
        elif pcap_path:
            Path(pcap_path).unlink(missing_ok=True)

        if close_after and self.traffic_window and self.traffic_window.winfo_exists():
            self.traffic_window.destroy()

    def _analyze_saved_pcap(self, dest_path, since):
        def run_j48():
            try:
                rows = analyze(dest_path, ROOT / "data" / "system_events.jsonl", since)
                live_capture.annotate(dest_path, rows)
                self.events.put(("capture_result", (dest_path.name, rows)))
            except Exception as exc:
                self.events.put(("info", f"[J48:SKIP] {dest_path.name}: {exc}"))

        threading.Thread(target=run_j48, daemon=True).start()

    def copy_selected_process_name(self, event=None):
        selected = self.alerts.selection()
        if not selected:
            self.status_var.set("Chọn một dòng cảnh báo trước khi sao chép.")
            return "break"
        process_name = self.alerts.set(selected[0], "process")
        if not process_name:
            return "break"
        self.root.clipboard_clear()
        self.root.clipboard_append(process_name)
        self.status_var.set(f"Đã sao chép tên tiến trình: {process_name}")
        return "break"

    def alert_for_row(self, row):
        return next((r["latest_alert"] for r in self.process_rows.values()
                     if r.get("row_id") == row), {})

    def open_process_folder(self, event):
        if self.alerts.identify_region(event.x, event.y) != "cell":
            return
        row = self.alerts.identify_row(event.y)
        path = Path(self.alert_for_row(row).get("executable_path") or "")
        try:
            if not path.is_absolute() or len(path.drive) != 2 or not path.parent.is_dir():
                raise FileNotFoundError
            os.startfile(str(path.parent))
        except (OSError, ValueError):
            messagebox.showwarning("Thư mục tiến trình",
                                   "Không thể mở thư mục cục bộ của tệp đã ghi nhận.",
                                   parent=self.root)

    def show_trace(self):
        selected = self.alerts.selection()
        if not selected:
            return
        window = tk.Toplevel(self.root)
        window.title("Truy vết tại lần cảnh báo gần nhất")
        window.transient(self.root)
        window.geometry(f"{min(1100, window.winfo_screenwidth()-60)}x{min(560, window.winfo_screenheight()-100)}")
        window.columnconfigure(0, weight=1)
        window.rowconfigure(0, weight=1)
        body = tk.Text(window, wrap="none", padx=16, pady=14, font=("Segoe UI", 13))
        body.grid(row=0, column=0, sticky="nsew")
        horizontal = ttk.Scrollbar(window, orient="horizontal", command=body.xview)
        vertical = ttk.Scrollbar(window, orient="vertical", command=body.yview)
        horizontal.grid(row=1, column=0, sticky="ew")
        vertical.grid(row=0, column=1, sticky="ns")
        body.configure(xscrollcommand=horizontal.set, yscrollcommand=vertical.set)
        body.insert("1.0", trace_text(self.alert_for_row(selected[0])))
        body.configure(state="disabled")
        ttk.Button(window, text="Đóng", command=window.destroy).grid(row=2, column=0, sticky="e", padx=10, pady=8)
        window.bind("<Escape>", lambda event: window.destroy())

    def show_alert_context_menu(self, event):
        row = self.alerts.identify_row(event.y)
        if row:
            self.alerts.selection_set(row)
            self.alerts.focus(row)
            self.alert_context_menu.tk_popup(event.x_root, event.y_root)

    def sort_rows(self, column, reverse):
        severity_order = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}

        def sort_key(item):
            value = self.alerts.set(item, column)
            if column in {"first_seen", "last_seen"}:
                return datetime.strptime(value, DISPLAY_TIME_FORMAT) if value else datetime.min
            if column in {"pid", "score", "count"}:
                try:
                    return (0, float(value))
                except (TypeError, ValueError):
                    return (1, 0)
            if column == "severity":
                return (0, severity_order.get(str(value).upper(), 0))
            return (0, str(value).casefold())

        items = list(self.alerts.get_children(""))
        items.sort(key=sort_key, reverse=reverse)
        for index, item in enumerate(items):
            self.alerts.move(item, "", index)

    def sort_by(self, column):
        reverse = self.sort_state.get(column, False)
        self.sort_rows(column, reverse)
        self.sort_state[column] = not reverse
        self.active_sort = (column, reverse)

    def apply_active_sort(self):
        if self.active_sort is not None:
            self.sort_rows(*self.active_sort)

    def start_monitor(self):
        if self.worker and self.worker.is_alive():
            return
        self.stop_event = threading.Event()
        self.start_button.configure(state="disabled")
        self.stop_button.configure(state="normal")
        self.status_var.set("Đang khởi động...")

        def run():
            try:
                emit = lambda kind, payload: self.events.put((kind, payload))
                try:
                    monitor.main(self.stop_event, lambda k, v: emit(k, v) if k != "stopped" else None)
                finally:
                    self.stop_event.set()
                    emit("stopped", "[STOP] Đã dừng giám sát tiến trình.")
            except Exception as exc:
                self.events.put(("error", f"[ERR] Không thể tiếp tục giám sát: {exc}"))

        self.worker = threading.Thread(target=run, name="detector-monitor", daemon=True)
        self.worker.start()

    def stop_monitor(self):
        if self.stop_event:
            self.status_var.set("Đang dừng...")
            self.stop_event.set()
            self.stop_button.configure(state="disabled")

    def process_events(self):
        alerts_changed = False
        for _ in range(120):
            try:
                kind, payload = self.events.get_nowait()
            except queue.Empty:
                break
            if kind == "interfaces":
                self.interface_ids = payload
                self.adapter["values"] = list(payload)
                preferred = next((name for name in ("Wi-Fi", "Ethernet") if name in payload),
                                 next(iter(payload), "Không tìm thấy card mạng"))
                self.adapter.set(preferred)
                if payload:
                    self.traffic_button.configure(state="normal")
            elif kind == "info":
                self.append_log(str(payload))
            elif kind == "status":
                if self.stop_event and not self.stop_event.is_set():
                    self.status_var.set("Đang giám sát")
                self.summary_var.set(
                    f"Máy: {payload['hostname']}  |  Tiến trình: {payload['processes']}  |  "
                    f"Kết nối: {payload['connections']}  |  CPU toàn máy: {payload['system_cpu_percent']:.1f}%  |  "
                    f"Cảnh báo: {payload['alerts']}  |  Cập nhật: {display_time(payload['timestamp'])}"
                )
            elif kind == "traffic_packet":
                self.traffic_packet_count += 1
                if self.traffic_table is not None and self.traffic_window and self.traffic_window.winfo_exists():
                    children = self.traffic_table.get_children("")
                    if len(children) >= 2000:
                        self.traffic_table.delete(*children[:200])
                    item_id = self.traffic_table.insert("", "end", values=payload)
                    self.traffic_table.see(item_id)
                    if self.traffic_packet_count % 10 == 0 or self.traffic_packet_count <= 20:
                        self.traffic_status_var.set(
                            f"Đang bắt gói trên {self.adapter.get()}… ({self.traffic_packet_count} gói)"
                        )
            elif kind == "traffic_done":
                pcap_path, since, error_message = payload
                self._handle_traffic_stopped(pcap_path, since, error_message)
            elif kind == "capture_result":
                name, rows = payload
                self.capture_panel.display(name, rows)
                self.append_log(f"[J48:DONE] file={name} triplets={len(rows)}")
            elif kind == "alert":
                alert = payload["alert"]
                severity = alert.get("severity", "low").upper()
                severity_rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
                process_name = alert.get("process_name", "unknown")
                pid = alert.get("pid")
                identity = payload.get("identity") or (
                    alert.get("hostname"), pid,
                    alert.get("process_created_at") or process_name,
                )
                prev_score = payload.get("prev_score")
                score_changed = payload.get("score_changed", True)
                indicators = {item.get("rule_id", "") for item in alert.get("indicators", [])}
                record = self.process_rows.get(identity)
                if record is None:
                    record = {
                        "process": process_name, "pid": pid, "severity": severity,
                        "score": alert.get("score", 0), "count": 0,
                        "first_seen": alert.get("timestamp", ""),
                        "last_seen": alert.get("timestamp", ""), "indicators": set(),
                    }
                    self.process_rows[identity] = record
                record["latest_alert"] = alert
                record["count"] += 1
                record["last_seen"] = alert.get("timestamp", "")
                record["score"] = max(record["score"], alert.get("score", 0))
                record["indicators"].update(indicators)
                if severity_rank.get(severity, 0) > severity_rank.get(record["severity"], 0):
                    record["severity"] = severity
                values = (
                    record["process"], record["pid"], record["severity"],
                    record["score"], record["count"], display_time(record["first_seen"]),
                    display_time(record["last_seen"]), ", ".join(sorted(record["indicators"])),
                )
                row_id = record.get("row_id")
                if row_id and self.alerts.exists(row_id):
                    self.alerts.item(row_id, values=values)
                else:
                    row_id = self.alerts.insert("", "end", values=values)
                    record["row_id"] = row_id
                if score_changed:
                    self.alert_count += 1
                alerts_changed = True
                if self.active_sort is None:
                    self.alerts.see(row_id)
                self.upsert_alert_log(identity, alert, prev_score, score_changed, record["count"])
            elif kind in {"stopped", "error"}:
                self.append_log(str(payload))
                self.status_var.set("Đã dừng" if kind == "stopped" else "Có lỗi")
                if not (self.traffic_worker and self.traffic_worker.is_alive()):
                    self.adapter.configure(state="readonly")
                self.start_button.configure(state="normal")
                self.stop_button.configure(state="disabled")
        if alerts_changed:
            levels = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
            for process_record in self.process_rows.values():
                levels[process_record["severity"]] += 1
            self.stats_var.set(
                f"Sự kiện đổi điểm: {self.alert_count}  |  Tiến trình: {len(self.process_rows)}  |  "
                f"Mức cao: {levels['HIGH']}  |  Trung bình: {levels['MEDIUM']}  |  Thấp: {levels['LOW']}"
            )
            self.apply_active_sort()
        self.root.after(80 if self.events.empty() else 10, self.process_events)

    def close(self):
        if self.traffic_worker and self.traffic_worker.is_alive():
            self.stop_traffic_sniff(close_window=True)
        if self.worker and self.worker.is_alive():
            self.stop_monitor()
            self.root.after(250, self.close_when_stopped)
        elif self.traffic_worker and self.traffic_worker.is_alive():
            self.root.after(250, self.close_when_stopped)
        else:
            self.root.destroy()

    def close_when_stopped(self):
        if (self.worker and self.worker.is_alive()) or (self.traffic_worker and self.traffic_worker.is_alive()):
            self.root.after(250, self.close_when_stopped)
        else:
            self.root.destroy()


def main():
    root = tk.Tk()
    DetectorApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
