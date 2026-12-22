"""Scan bytes for malware, loading ClamAV only while a scan runs.

Listens on TCP and speaks two commands of the clamd protocol: zPING and
zINSTREAM. Each INSTREAM request writes the received bytes to a temporary file
and starts one clamscan process, so the memory for the signatures (about 1 GiB)
is released again as soon as the scan ends.

The only reply that means "clean" is `stream: OK`. It is sent only when clamscan
exits with 0 and says so about the file. Everything else is `FOUND` or `ERROR`.
"""

import logging
import os
import re
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger("scanner")

PORT = 3310
IO_TIMEOUT = 30
MIB = 1024 * 1024
# Limits for what is unpacked from the input. clamscan skips whatever is over a
# limit, so --alert-exceeds-max below turns every such skip into a rejection.
MAX_UNPACKED_FILE = 128 * MIB
MAX_UNPACKED_TOTAL = 512 * MIB


@dataclass(frozen=True)
class Settings:
    max_bytes: int = 64 * MIB
    timeout: int = 120
    max_signature_age_days: int = 7
    block_macros: bool = True
    block_encrypted: bool = True
    clamscan: str = "clamscan"
    database: str = "/var/lib/clamav"


def load_settings(environ: Mapping[str, str]) -> Settings:
    def positive_integer(name: str, default: int) -> int:
        value = environ.get(name, str(default))
        if not re.fullmatch(r"[0-9]{1,18}", value) or int(value) == 0:
            raise ValueError(f"{name} must be a positive integer, got: {value}")
        return int(value)

    def on_off(name: str) -> bool:
        value = environ.get(name, "on")
        if value not in ("on", "off"):
            raise ValueError(f"{name} must be on or off, got: {value}")
        return value == "on"

    settings = Settings(
        max_bytes=positive_integer("SCANNER_MAX_BYTES", Settings.max_bytes),
        timeout=positive_integer("SCANNER_TIMEOUT", Settings.timeout),
        max_signature_age_days=positive_integer(
            "SCANNER_MAX_SIGNATURE_AGE_DAYS", Settings.max_signature_age_days
        ),
        block_macros=on_off("SCANNER_BLOCK_MACROS"),
        block_encrypted=on_off("SCANNER_BLOCK_ENCRYPTED"),
    )
    if settings.max_bytes > MAX_UNPACKED_FILE:
        raise ValueError(f"SCANNER_MAX_BYTES must be at most {MAX_UNPACKED_FILE}")
    return settings


def signatures_present(settings: Settings) -> bool:
    return all(
        any(
            Path(settings.database, name + suffix).is_file()
            for suffix in (".cvd", ".cld")
        )
        for name in ("main", "daily")
    )


def clamscan_command(settings: Settings, path: str, workdir: str) -> list[str]:
    def yes_no(value: bool) -> str:
        return "yes" if value else "no"

    # clamscan uses the first value when an option is given twice.
    return [
        settings.clamscan,
        "--stdout",
        "--no-summary",
        f"--database={settings.database}",
        f"--tempdir={workdir}",
        f"--fail-if-cvd-older-than={settings.max_signature_age_days}",
        f"--alert-macros={yes_no(settings.block_macros)}",
        f"--alert-encrypted={yes_no(settings.block_encrypted)}",
        "--alert-exceeds-max=yes",
        f"--max-filesize={MAX_UNPACKED_FILE}",
        f"--max-scansize={MAX_UNPACKED_TOTAL}",
        "--max-files=10000",
        "--max-recursion=17",
        f"--max-scantime={settings.timeout * 1000}",
        # Exceeding these raises no alert, so set them to the largest input.
        f"--max-htmlnormalize={settings.max_bytes}",
        f"--max-htmlnotags={settings.max_bytes}",
        f"--max-scriptnormalize={settings.max_bytes}",
        path,
    ]


def verdict(returncode: int, output: str, path: str, size: int) -> str:
    """Translate the result of clamscan into a clamd reply."""
    prefix = f"{path}: "
    results = [
        line.removeprefix(prefix)
        for line in output.splitlines()
        if line.startswith(prefix)
    ]
    # Checked before the exit code: exceeding a limit can be FOUND with code 2.
    for result in results:
        if found := re.fullmatch(r"([\x21-\x7e]{1,200}) FOUND", result):
            return f"stream: {found[1]} FOUND"
    if returncode == 0 and results == ["OK" if size else "Empty file"]:
        return "stream: OK"
    return "stream: scan failed ERROR"


class Handler(socketserver.BaseRequestHandler):
    server: "Server"

    def handle(self) -> None:
        self.request.settimeout(IO_TIMEOUT)
        try:
            self.request.sendall(self.reply().encode("ascii") + b"\0")
        except OSError as exc:
            logger.warning("request failed: %r", exc)

    def reply(self) -> str:
        command = b""
        while not command.endswith(b"\0") and len(command) < 16:
            command += self.receive(1)
        if command == b"zPING\0":
            if signatures_present(self.server.settings):
                return "PONG"
            return "signatures are missing ERROR"
        if command == b"zINSTREAM\0":
            # One at a time: every running clamscan needs its own 1 GiB.
            with self.server.scan_lock:
                return self.scan()
        return "UNKNOWN COMMAND ERROR"

    def receive(self, length: int) -> bytes:
        data = self.request.recv(length)
        if not data:
            raise ConnectionError("closed by the client")
        return data

    def receive_exactly(self, length: int) -> bytes:
        data = bytearray()
        while len(data) < length:
            data += self.receive(min(length - len(data), 64 * 1024))
        return bytes(data)

    def scan(self) -> str:
        settings = self.server.settings
        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="scan-") as workdir:
            path = os.path.join(workdir, "input")
            size = 0
            with open(path, "wb") as file:
                while length := struct.unpack("!I", self.receive_exactly(4))[0]:
                    size += length
                    if size > settings.max_bytes:
                        return "INSTREAM size limit exceeded. ERROR"
                    file.write(self.receive_exactly(length))
            try:
                process = subprocess.run(
                    clamscan_command(settings, path, workdir),
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=settings.timeout,
                )
            except subprocess.TimeoutExpired:
                logger.error("clamscan did not finish in %d s", settings.timeout)
                return "stream: scan timed out ERROR"
            result = verdict(process.returncode, process.stdout, path, size)
        logger.info("%d bytes, %.1f s, %s", size, time.monotonic() - started, result)
        if result.endswith("ERROR"):
            logger.error(
                "clamscan exited with %d: %s",
                process.returncode,
                (process.stdout + process.stderr).strip()[-2000:],
            )
        return result


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address: tuple[str, int], settings: Settings) -> None:
        self.settings = settings
        self.scan_lock = threading.Lock()
        super().__init__(address, Handler)


def main() -> None:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    try:
        settings = load_settings(os.environ)
    except ValueError as exc:
        print(f"scanner: {exc}", file=sys.stderr)
        sys.exit(64)
    with Server(("0.0.0.0", PORT), settings) as server:
        logger.info("listening on port %d, %s", PORT, settings)
        server.serve_forever()


if __name__ == "__main__":
    main()
