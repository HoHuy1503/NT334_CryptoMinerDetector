"""Record one local interface and store J48 results in PCAPNG section comments."""
import csv
import io
import ipaddress
import os
from pathlib import Path
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
from datetime import datetime

try:
    import psutil
except ImportError:
    psutil = None

from pcap_panel import EVIDENCE, FIELDS, ROOT, analyze
from traffic_evidence import CAPTURE_COMMENT

DUMPCAP = shutil.which("dumpcap") or r"C:\Program Files\Wireshark\dumpcap.exe"
TSHARK = shutil.which("tshark") or r"C:\Program Files\Wireshark\tshark.exe"


def local_host_capture_filter(adapter_label=None):
    """Build a BPF capture filter that only captures unicast traffic of this machine."""
    if adapter_label and adapter_label.casefold() in {"loopback", "lo"}:
        return "host 127.0.0.1 or host ::1"
    ips = set()
    if psutil is not None:
        try:
            addrs_by_nic = psutil.net_if_addrs()
            target_nics = (
                [addrs_by_nic[adapter_label]]
                if adapter_label and adapter_label in addrs_by_nic
                else list(addrs_by_nic.values())
            )
            for snics in target_nics:
                for snic in snics:
                    raw = str(snic.address or "").split("%", 1)[0]
                    try:
                        addr = ipaddress.ip_address(raw)
                    except ValueError:
                        continue
                    if not (addr.is_loopback or addr.is_multicast or addr.is_unspecified or addr.is_link_local):
                        ips.add(str(addr))
        except Exception:
            pass
    if not ips:
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None):
                raw = str(info[4][0]).split("%", 1)[0]
                try:
                    addr = ipaddress.ip_address(raw)
                except ValueError:
                    continue
                if not (addr.is_loopback or addr.is_multicast or addr.is_unspecified or addr.is_link_local):
                    ips.add(str(addr))
        except OSError:
            pass
    if not ips:
        return "not broadcast and not multicast"
    host_clauses = " or ".join(f"host {ip}" for ip in sorted(ips))
    return f"({host_clauses}) and not broadcast and not multicast"


def interfaces():
    result = subprocess.run([DUMPCAP, "-D"], capture_output=True, text=True,
                            errors="replace", timeout=10, check=True,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return [line.split(". ", 1)[1] for line in result.stdout.splitlines() if ". " in line]


def interface_names(entries):
    """Map dumpcap display descriptions to their original capture IDs."""
    names = {}
    for entry in entries:
        device, separator, description = entry.partition(" (")
        label = description.removesuffix(")") if separator else device
        if device.casefold().endswith("npf_loopback"):
            label = "Loopback"
        base = label
        number = 1
        while label in names:
            number += 1
            label = f"{base} ({number})"
        names[label] = device
    return names


def record(interface, path, stop):
    # The helper owns a separate hidden console so Ctrl+Break reaches dumpcap only there.
    startup = subprocess.STARTUPINFO()
    startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    with subprocess.Popen([sys.executable, __file__, interface, str(path)],
                          stdin=subprocess.PIPE, stderr=subprocess.PIPE, startupinfo=startup,
                          creationflags=subprocess.CREATE_NEW_CONSOLE) as helper:
        while helper.poll() is None and not stop.wait(0.2):
            pass
        _, error = helper.communicate()
        if helper.returncode:
            raise RuntimeError(error.decode(errors="replace")[-900:] or "Không thể ghi PCAPNG")


def helper(interface, path):
    bpf = local_host_capture_filter()
    return capture_helper([DUMPCAP, "-q", "-p", "-f", bpf, "-i", interface, "-w", path])


def capture_helper(cmd):
    # The hidden console belongs to the helper and Wireshark's capture processes.
    signal.signal(signal.SIGBREAK, lambda *_: None)
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL)

    def stop_on_eof():
        sys.stdin.buffer.read()
        if proc.poll() is None:
            import ctypes
            ctypes.windll.kernel32.GenerateConsoleCtrlEvent(1, 0)
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                print("Công cụ bắt gói không phản hồi khi dừng.", file=sys.stderr)
                proc.kill()

    threading.Thread(target=stop_on_eof, daemon=True).start()
    return proc.wait()


def annotate(path, rows):
    # dumpcap writes one section. Preserve packets and existing header options.
    temp = path.with_suffix(".annotated.tmp")
    try:
        with path.open("rb") as source, temp.open("wb") as out:
            prefix = source.read(12)
            if prefix[:4] != bytes.fromhex("0a0d0d0a"):
                raise ValueError("Invalid PCAPNG header")
            order = "<" if prefix[8:] == bytes.fromhex("4d3c2b1a") else ">"
            size = struct.unpack(order + "I", prefix[4:8])[0]
            body = prefix[8:] + source.read(size - 16)
            if source.read(4) != prefix[4:8]:
                raise ValueError("Incomplete PCAPNG section header")
            if len(body) > 16 and body.endswith(bytes(4)):
                body = body[:-4]
            buf = io.StringIO()
            writer = csv.DictWriter(buf, fieldnames=[*FIELDS, "prediction", *EVIDENCE], lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)
            comments = bytearray()
            chunk = bytearray()
            for line in (CAPTURE_COMMENT + buf.getvalue()).splitlines(True):
                data = line.encode()
                if len(chunk) + len(data) > 60000:
                    comments.extend(struct.pack(order + "HH", 1, len(chunk)) + chunk + bytes(-len(chunk)%4))
                    chunk.clear()
                chunk.extend(data)
            comments.extend(struct.pack(order + "HH", 1, len(chunk)) + chunk + bytes(-len(chunk)%4))
            length = struct.pack(order + "I", len(body) + len(comments) + 16)
            out.write(prefix[:4] + length + body + comments + bytes(4) + length)
            shutil.copyfileobj(source, out)
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def session(interface, stop, emit, monitor_done=None):
    since = datetime.now().astimezone()
    path = ROOT / "data" / "pcaps" / datetime.now().strftime("session_%Y%m%d_%H%M%S_%f.pcapng")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        record(interface, path, stop)
    except Exception as exc:
        stop.set()
        emit("info", f"Không thể ghi lưu lượng tại {path}. Phiên giám sát sẽ dừng: {exc}")
        return
    stop.set()
    if monitor_done is not None:
        monitor_done.wait()
    try:
        emit("info", f"Đã ghi {path}. Đang phân tích J48…")
        rows = analyze(path, ROOT / "data" / "system_events.jsonl", since)
        annotate(path, rows)
        emit("capture_result", (path.name, rows))
    except Exception as exc:
        emit("info", f"Lỗi thu hoặc phân tích tại {path}: {exc}")
    except SystemExit as exc:
        emit("info", f"Lỗi đọc bản ghi {path}: {exc}")


def sniff_live(interface, pcap_path, stop, on_packet, on_done, adapter_label=None):
    """Stream live packets from this host only (-p + host BPF filter) using tshark."""
    since = datetime.now().astimezone()
    pcap_path.parent.mkdir(parents=True, exist_ok=True)
    bpf = local_host_capture_filter(adapter_label)
    cmd = [
        TSHARK, "-l", "-n", "-P", "-p", "-f", bpf, "-i", interface, "-w", str(pcap_path),
        "-T", "fields", "-E", "occurrence=f", "-E", "separator=\t",
        "-e", "frame.number",
        "-e", "frame.time_relative",
        "-e", "ip.src",
        "-e", "ipv6.src",
        "-e", "ip.dst",
        "-e", "ipv6.dst",
        "-e", "tcp.srcport",
        "-e", "udp.srcport",
        "-e", "tcp.dstport",
        "-e", "udp.dstport",
        "-e", "_ws.col.Protocol",
        "-e", "frame.len",
        "-e", "_ws.col.Info",
    ]
    proc = None
    error_message = None
    try:
        options = {}
        if os.name == "nt":
            startup = subprocess.STARTUPINFO()
            startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            options.update(startupinfo=startup, creationflags=subprocess.CREATE_NEW_CONSOLE)
            cmd = [sys.executable, __file__, "--capture-helper", *cmd]
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE if os.name == "nt" else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            **options,
        )

        def watch_stop():
            stop.wait()
            if proc.poll() is not None:
                return
            if proc.stdin is not None:
                proc.stdin.close()
            else:
                proc.send_signal(signal.SIGINT)

        stderr = []
        def read_errors():
            stderr.append(proc.stderr.read())

        error_reader = threading.Thread(target=read_errors, daemon=True)
        error_reader.start()
        threading.Thread(target=watch_stop, daemon=True).start()
        for line in proc.stdout:
            if stop.is_set():
                continue
            parts = line.rstrip("\r\n").split("\t")
            if len(parts) < 13:
                parts.extend([""] * (13 - len(parts)))
            no, rel_time, ip4_s, ip6_s, ip4_d, ip6_d, tcp_sp, udp_sp, tcp_dp, udp_dp, proto, length, info = parts[:13]
            src_ip = ip4_s or ip6_s or "—"
            dst_ip = ip4_d or ip6_d or "—"
            sport = tcp_sp or udp_sp
            dport = tcp_dp or udp_dp
            src = f"{src_ip}:{sport}" if sport else src_ip
            dst = f"{dst_ip}:{dport}" if dport else dst_ip
            try:
                t_fmt = f"{float(rel_time):.4f}"
            except ValueError:
                t_fmt = rel_time or "0.0000"
            on_packet((no or "?", t_fmt, src, dst, proto or "RAW", length or "0", info or ""))
        proc.wait(timeout=3)
        error_reader.join()
        if proc.returncode and not stop.is_set():
            err = "".join(stderr).strip()
            error_message = err[-500:] or f"TShark dừng với mã {proc.returncode}"
    except Exception as exc:
        error_message = str(exc)
    finally:
        if proc and proc.poll() is None:
            proc.kill()
        on_done(pcap_path, since, error_message)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--capture-helper"]:
        sys.exit(capture_helper(sys.argv[2:]))
    sys.exit(helper(*sys.argv[1:]))
