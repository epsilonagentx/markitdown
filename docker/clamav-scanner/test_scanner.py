"""Tests for the listener with a stand-in for clamscan, so no signatures are needed.

python3 -m unittest discover docker/clamav-scanner
"""

import logging
import os
import socket
import struct
import tempfile
import textwrap
import threading
import time
import unittest
from dataclasses import replace
from pathlib import Path

import scanner

# Behaves as the content of the scanned file asks it to.
FAKE_CLAMSCAN = """\
    #!/usr/bin/env python3
    import json, os, signal, sys, time
    path = sys.argv[-1]
    log = os.path.join(os.path.dirname(os.path.abspath(__file__)), "runs")
    def record(event):
        with open(log, "a") as file:
            file.write(json.dumps([event, sys.argv[1:]]) + "\\n")
    record("start")
    content = open(path, "rb").read()
    if content.startswith(b"sleep"):
        time.sleep(float(content[5:]))
    record("end")
    if not content:
        print(path + ": Empty file")
    elif content == b"infected":
        print(path + ": Eicar-Test-Signature FOUND"); sys.exit(1)
    elif content == b"over limit":
        print(path + ": Heuristics.Limits.Exceeded.MaxFileSize FOUND")
        print(path + ": Virus(es) detected ERROR"); sys.exit(2)
    elif content == b"error":
        print(path + ": Can't write to file ERROR"); sys.exit(2)
    elif content == b"ok but failed":
        print(path + ": OK"); sys.exit(2)
    elif content == b"silent":
        pass
    elif content == b"crash":
        os.kill(os.getpid(), signal.SIGKILL)  # no core dump, unlike os.abort()
    else:
        print(path + ": OK")
"""


def frame(content, chunk=5):
    chunks = [content[i : i + chunk] for i in range(0, len(content), chunk)]
    return b"".join(struct.pack("!I", len(c)) + c for c in chunks) + bytes(4)


class ScannerTest(unittest.TestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.workdirs = self.folder / "tmp"
        self.workdirs.mkdir()
        original = tempfile.tempdir
        tempfile.tempdir = str(self.workdirs)
        self.addCleanup(setattr, tempfile, "tempdir", original)

        clamscan = self.folder / "clamscan"
        clamscan.write_text(textwrap.dedent(FAKE_CLAMSCAN))
        clamscan.chmod(0o755)
        for name in ("main.cvd", "daily.cld"):
            (self.folder / name).touch()
        self.settings = scanner.Settings(
            max_bytes=100, timeout=5, clamscan=str(clamscan), database=str(self.folder)
        )

    def start(self, **changes):
        server = scanner.Server(("127.0.0.1", 0), replace(self.settings, **changes))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.address = server.server_address

    def ask(self, request):
        with socket.create_connection(self.address, timeout=20) as connection:
            connection.sendall(request)
            reply = b""
            while data := connection.recv(1024):
                reply += data
            return reply

    def scan(self, content):
        return self.ask(b"zINSTREAM\0" + frame(content))

    def runs(self):
        log = self.folder / "runs"
        return log.read_text().splitlines() if log.exists() else []

    def test_clean(self):
        self.start()
        self.assertEqual(self.scan(b"hello world"), b"stream: OK\0")
        self.assertEqual(self.scan(b""), b"stream: OK\0")

    def test_found(self):
        self.start()
        self.assertEqual(
            self.scan(b"infected"), b"stream: Eicar-Test-Signature FOUND\0"
        )
        self.assertEqual(
            self.scan(b"over limit"),
            b"stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND\0",
        )

    def test_anything_unclear_is_an_error(self):
        self.start()
        for content in (b"error", b"ok but failed", b"silent", b"crash"):
            with self.subTest(content):
                self.assertEqual(self.scan(content), b"stream: scan failed ERROR\0")

    def test_missing_clamscan_never_reports_clean(self):
        self.start(clamscan=str(self.folder / "missing"))
        self.assertEqual(self.scan(b"hello"), b"")

    def test_timeout_is_an_error(self):
        self.start(timeout=1)
        started = time.monotonic()
        self.assertEqual(self.scan(b"sleep10"), b"stream: scan timed out ERROR\0")
        self.assertLess(time.monotonic() - started, 5)

    def test_size_limit(self):
        self.start()
        self.assertEqual(self.scan(b"x" * 100), b"stream: OK\0")
        self.assertEqual(len(self.runs()), 2)
        header = b"zINSTREAM\0" + struct.pack("!I", 101)
        self.assertEqual(self.ask(header), b"INSTREAM size limit exceeded. ERROR\0")
        self.assertEqual(len(self.runs()), 2)

    def test_incomplete_input_is_not_scanned(self):
        self.start()
        with socket.create_connection(self.address, timeout=20) as connection:
            connection.sendall(b"zINSTREAM\0" + struct.pack("!I", 50) + b"partial")
            connection.shutdown(socket.SHUT_WR)
            self.assertEqual(connection.recv(100), b"")
        self.assertEqual(self.runs(), [])

    def test_nothing_is_left_behind(self):
        self.start(timeout=1)
        for content in (b"hello", b"infected", b"error", b"sleep10", b"x" * 101):
            self.scan(content)
        self.assertEqual(os.listdir(self.workdirs), [])

    def test_scans_run_one_at_a_time_and_ping_still_answers(self):
        self.start()
        threads = [
            threading.Thread(target=self.scan, args=(b"sleep0.5",)) for _ in range(3)
        ]
        for thread in threads:
            thread.start()
        started = time.monotonic()
        self.assertEqual(self.ask(b"zPING\0"), b"PONG\0")
        self.assertLess(time.monotonic() - started, 0.5)
        for thread in threads:
            thread.join()
        events = [line.split('"')[1] for line in self.runs()]
        self.assertEqual(events, ["start", "end"] * 3)

    def test_ping_needs_signatures(self):
        self.start()
        (self.folder / "daily.cld").unlink()
        self.assertEqual(self.ask(b"zPING\0"), b"signatures are missing ERROR\0")

    def test_unknown_command(self):
        self.start()
        self.assertEqual(self.ask(b"zSHUTDOWN\0"), b"UNKNOWN COMMAND ERROR\0")

    def test_strict_options_are_the_default(self):
        self.start()
        self.scan(b"hello")
        for option in (
            "--alert-macros=yes",
            "--alert-encrypted=yes",
            "--alert-exceeds-max=yes",
            "--fail-if-cvd-older-than=7",
        ):
            self.assertIn(f'"{option}"', self.runs()[0])


class SettingsTest(unittest.TestCase):
    def test_defaults(self):
        self.assertEqual(scanner.load_settings({}), scanner.Settings())

    def test_rules_can_be_relaxed(self):
        settings = scanner.load_settings(
            {"SCANNER_BLOCK_MACROS": "off", "SCANNER_BLOCK_ENCRYPTED": "off"}
        )
        command = scanner.clamscan_command(settings, "input", "tmp")
        self.assertIn("--alert-macros=no", command)
        self.assertIn("--alert-encrypted=no", command)
        self.assertIn("--alert-exceeds-max=yes", command)

    def test_invalid(self):
        for name, value in (
            ("SCANNER_BLOCK_MACROS", "false"),
            ("SCANNER_BLOCK_ENCRYPTED", ""),
            ("SCANNER_TIMEOUT", "0"),
            ("SCANNER_MAX_BYTES", "64M"),
            ("SCANNER_MAX_BYTES", str(scanner.MAX_UNPACKED_FILE + 1)),
            ("SCANNER_MAX_SIGNATURE_AGE_DAYS", "-1"),
        ):
            with self.subTest(name=name, value=value):
                with self.assertRaisesRegex(ValueError, name):
                    scanner.load_settings({name: value})


if __name__ == "__main__":
    unittest.main()
