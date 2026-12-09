import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from traffic_evidence import enrich, saved_processes


class TrafficEvidenceTests(unittest.TestCase):
    def test_recovers_processes_from_split_capture_comments(self):
        chunks = [
            b"CryptoMinerDetector J48\nsrc,dst,dport,processes\n192.0.2.1,198.51.100.2,443,42 (client.exe)\n",
            b"198.51.100.2,192.0.2.1,50000,42 (client.exe)\n",
        ]
        options = b"".join(struct.pack("<HH", 1, len(chunk)) + chunk + bytes(-len(chunk) % 4)
                           for chunk in chunks) + bytes(4)
        size = 28 + len(options)
        header = struct.pack("<IIIHHq", 0x0A0D0D0A, size, 0x1A2B3C4D, 1, 0, -1)
        with tempfile.TemporaryDirectory() as tmp:
            capture = Path(tmp) / "test.pcapng"
            capture.write_bytes(header + options + struct.pack("<I", size))
            self.assertEqual(saved_processes(capture), {
                ("192.0.2.1", "198.51.100.2", "443"): "42 (client.exe)",
                ("198.51.100.2", "192.0.2.1", "50000"): "42 (client.exe)",
            })

    def test_historical_owner_matches_socket_and_time(self):
        rows = [{"src": "192.0.2.1", "dst": "198.51.100.2", "dport": "443"}]
        tshark = MagicMock()
        tshark.__enter__.return_value = tshark
        tshark.wait.return_value = 0
        tshark.stdout = [
            "\t".join(("0", "192.0.2.1", "50000", "198.51.100.2", "443",
                       "1", "0", "", "", "", timestamp)) + "\n"
            for timestamp in ("10.0", "20.0")
        ]
        samples = []
        for pid, observed_at, remote in (
            (40, "1970-01-01T00:00:19+00:00", "198.51.100.2:443"),
            (41, "1970-01-01T00:00:21+00:00", "198.51.100.2:443"),
            (42, "1970-01-01T00:00:19+00:00", "198.51.100.2:444"),
        ):
            samples.append({
                "timestamp": "1970-01-01T00:00:22+00:00",
                "processes": [{"pid": pid, "name": "client.exe"}],
                "connections": [{"timestamp": observed_at, "pid": pid,
                                 "local_address": "192.0.2.1:50000", "remote_address": remote}],
            })
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "system_events.jsonl"
            log.write_text("\n".join(map(json.dumps, samples)), encoding="utf-8")
            with patch("traffic_evidence.subprocess.Popen", return_value=tshark):
                results = enrich("test.pcapng", rows, snapshots=log)
        self.assertEqual(results[0]["processes"], "40 (client.exe)")


if __name__ == "__main__":
    unittest.main()
