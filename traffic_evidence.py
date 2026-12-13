"""Passive evidence from the same TCP streams as the feature extractor."""
import csv
import io
import json
import shutil
import struct
import subprocess
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from extract_features import TCP_FILTER

CAPTURE_COMMENT = "CryptoMinerDetector J48\n"


def saved_processes(capture):
    """Read process evidence recorded by Python or Rust in the first PCAPNG section."""
    with Path(capture).open("rb") as source:
        prefix = source.read(12)
        if prefix[:4] != b"\x0a\x0d\x0d\x0a":
            return {}
        order = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(prefix[8:])
        if order is None:
            return {}
        size = struct.unpack_from(order + "I", prefix, 4)[0]
        if size < 28 or size % 4 or size > source.seek(0, io.SEEK_END):
            return {}
        source.seek(size - 4)
        if source.read(4) != prefix[4:8]:
            return {}
        source.seek(24)
        chunks = []
        while source.tell() + 4 <= size - 4:
            code, length = struct.unpack(order + "HH", source.read(4))
            if code == 0:
                break
            padded_length = (length + 3) & ~3
            if source.tell() + padded_length > size - 4:
                return {}
            value = source.read(padded_length)[:length]
            if code != 1:
                continue
            comment = value.decode("utf-8", errors="replace")
            if comment.startswith(CAPTURE_COMMENT):
                chunks = [comment[len(CAPTURE_COMMENT):]]
            elif chunks:
                chunks.append(comment)
    try:
        reader = csv.DictReader(io.StringIO("".join(chunks)))
        if not {"src", "dst", "dport", "processes"}.issubset(reader.fieldnames or ()):
            return {}
        return {(row["src"], row["dst"], row["dport"]): row["processes"]
                for row in reader if row.get("processes")}
    except csv.Error:
        return {}


def socket_owners(snapshots, pairs, first, last):
    owners = defaultdict(list)
    if snapshots is None or not Path(snapshots).is_file() or not pairs:
        return owners
    with Path(snapshots).open(encoding="utf-8-sig", errors="replace") as records:
        for line in records:
            try:
                sample = json.loads(line)
                sample_time = datetime.fromisoformat(sample["timestamp"]).timestamp()
                if sample_time < first:
                    continue
            except (TypeError, ValueError, KeyError, OverflowError):
                continue
            names = {str(p["pid"]): p.get("name") for p in (sample.get("processes") or ())
                     if isinstance(p, dict) and "pid" in p}
            for conn in sample.get("connections") or ():
                if not isinstance(conn, dict):
                    continue
                kind = conn.get("conn_type") or conn.get("type")
                if kind is not None and str(kind) not in {"1", "SOCK_STREAM"}:
                    continue
                pid = conn.get("pid")
                local = conn.get("local_address")
                remote = conn.get("remote_address")
                if pid is None or not isinstance(local, str) or not isinstance(remote, str):
                    continue
                pair = tuple(sorted((local, remote)))
                if pair in pairs:
                    try:
                        observed_at = datetime.fromisoformat(conn.get("timestamp") or sample["timestamp"]).timestamp()
                    except (TypeError, ValueError, OverflowError):
                        continue
                    if first <= observed_at <= last:
                        owners[pair].append((observed_at, f"{pid} ({names.get(str(pid)) or '?'})"))
    return owners


def enrich(capture, rows, snapshots=None, since=None, recorded=None):
    fields = ("tcp.stream", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport",
              "tcp.flags.syn", "tcp.flags.ack", "tls.handshake.extensions_server_name",
              "http.host", "tcp.payload", "frame.time_epoch")
    tool = shutil.which("tshark") or r"C:\Program Files\Wireshark\tshark.exe"
    cmd = [tool, "-n", "-r", str(capture), "-Y", TCP_FILTER, "-T", "fields",
           "-E", "occurrence=f"]
    for field in fields:
        cmd.extend(("-e", field))
    groups = defaultdict(set)
    hosts, initiators, methods, endpoints = {}, {}, {}, {}
    windows = {}
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, encoding="utf-8",
                          errors="replace",
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as proc:
        for line in proc.stdout:
            stream, src, sport, dst, dport, syn, ack, sni, host, payload, timestamp = line.rstrip("\r\n").split("\t")
            if not all((stream, src, sport, dst, dport)):
                continue
            groups[src, dst, dport].add(stream)
            endpoints[stream] = tuple(sorted((f"{src}:{sport}", f"{dst}:{dport}")))
            if snapshots is not None and timestamp:
                observed_at = float(timestamp)
                first, last = windows.get(stream, (observed_at, observed_at))
                windows[stream] = (min(first, observed_at), max(last, observed_at))
            if syn == "1" and ack == "0":
                initiators.setdefault(stream, f"{src}:{sport}")
            if sni or host:
                hosts.setdefault(stream, set()).add(sni or host)
            if payload and len(payload) <= 131072:
                try:
                    for message in bytes.fromhex(payload.replace(":", "")).splitlines():
                        if not message.lstrip().startswith(b"{"):
                            continue
                        try:
                            method = json.loads(message).get("method")
                        except (ValueError, AttributeError, RecursionError):
                            continue
                        if method in ("mining.notify", "mining.submit"):
                            methods.setdefault(stream, {}).setdefault(method, set()).add(f"{src}:{sport}")
                except ValueError:
                    pass
        if proc.wait():
            raise RuntimeError("TShark không đọc được bằng chứng TCP.")
    owners = {}
    if windows:
        first = since.timestamp() if since else min(window[0] for window in windows.values())
        last = float("inf") if since else max(window[1] for window in windows.values())
        owners = socket_owners(snapshots, set(endpoints.values()), first, last)
    recorded = recorded or {}
    for row in rows:
        key = row["src"], row["dst"], row["dport"]
        streams = groups[key]
        confirmed = [s for s in streams if any(a != b for a in methods.get(s, {}).get("mining.notify", ())
                                              for b in methods.get(s, {}).get("mining.submit", ()))]
        processes = recorded.get(key)
        if not processes:
            pids = set()
            for stream in streams & windows.keys():
                first, last = windows[stream] if since is None else (since.timestamp(), float("inf"))
                pids.update(name for observed_at, name in owners.get(endpoints[stream], ())
                            if first <= observed_at <= last)
            processes = ", ".join(sorted(pids))
        row.update(domains=", ".join(sorted({host for s in streams for host in hosts.get(s, ())})),
                   streams=", ".join(sorted(streams, key=int)),
                   initiators=", ".join(sorted({initiators[s] for s in streams if s in initiators})),
                   processes=processes,
                   stratum_streams=", ".join(sorted(confirmed, key=int)))
    return rows
