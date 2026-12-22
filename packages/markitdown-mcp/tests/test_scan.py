"""The input of a conversion is scanned before anything parses it."""

import asyncio
import base64
import io
import socketserver
import struct
import subprocess
import sys
import threading
import time
import zipfile
from unittest.mock import Mock

import pytest
import requests
from markitdown import DocumentConverter, DocumentConverterResult, MarkItDown
from mcp.server.mcpserver.exceptions import ToolError

from markitdown_mcp import __main__ as server
from markitdown_mcp import _scan
from markitdown_mcp._scan import ScanningMarkItDown, ScanSettings, ScanSettingsError

CLEAN = b"stream: OK\0"
CONTENT = b"scanned content"


class FakeClamd(socketserver.ThreadingTCPServer):
    """Records what it is sent and answers every INSTREAM with a fixed reply."""

    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), FakeClamdHandler)
        self.port = self.server_address[1]
        self.reply = CLEAN
        self.delay = 0.0
        self.scanned = []


class FakeClamdHandler(socketserver.StreamRequestHandler):
    def handle(self):
        assert self.rfile.read(10) == b"zINSTREAM\0"
        data = b""
        while length := struct.unpack("!I", self.rfile.read(4))[0]:
            data += self.rfile.read(length)
        self.server.scanned.append(data)
        time.sleep(self.server.delay)
        self.wfile.write(self.server.reply)


class RecordingConverter(DocumentConverter):
    """Accepts everything and records the bytes it was asked to look at."""

    def __init__(self):
        self.seen = []

    def accepts(self, file_stream, stream_info, **kwargs):
        position = file_stream.tell()
        self.seen.append(file_stream.read())
        file_stream.seek(position)
        return True

    def convert(self, file_stream, stream_info, **kwargs):
        return DocumentConverterResult(markdown=file_stream.read().decode())


@pytest.fixture
def clamd(monkeypatch):
    with FakeClamd() as fake:
        threading.Thread(target=fake.serve_forever, daemon=True).start()
        monkeypatch.setenv("MARKITDOWN_SCAN", "required")
        monkeypatch.setenv("MARKITDOWN_CLAMD_HOST", "127.0.0.1")
        monkeypatch.setenv("MARKITDOWN_CLAMD_PORT", str(fake.port))
        monkeypatch.setenv("MARKITDOWN_SCAN_TIMEOUT", "10")
        yield fake
        fake.shutdown()


@pytest.fixture
def converter(monkeypatch):
    """Make a recording converter the first one that every conversion tries."""
    recorder = RecordingConverter()
    enable_builtins = MarkItDown.enable_builtins

    def enable_with_recorder(self, **kwargs):
        enable_builtins(self, **kwargs)
        self.register_converter(recorder, priority=-1)

    monkeypatch.setattr(MarkItDown, "enable_builtins", enable_with_recorder)
    return recorder


@pytest.fixture(params=["file", "data", "http"])
def uri(request, monkeypatch, tmp_path):
    """The same content behind each kind of URI."""
    if request.param == "file":
        path = tmp_path / "private-name.txt"
        path.write_bytes(CONTENT)
        return path.as_uri()
    if request.param == "data":
        return "data:text/plain;base64," + base64.b64encode(CONTENT).decode()

    url = "http://example.com/sample.txt"

    def get(*args, **kwargs):
        response = requests.Response()
        response.status_code = 200
        response.url = url
        response.headers["content-type"] = "text/plain"
        response.raw = io.BytesIO(CONTENT)
        return response

    monkeypatch.setattr(requests.Session, "get", get)
    return url


def convert(uri):
    result = asyncio.run(server.mcp.call_tool("convert_to_markdown", {"uri": uri}))
    return result.content[0].text


def rejection(uri):
    with pytest.raises(ToolError) as caught:
        convert(uri)
    return str(caught.value)


def test_clean_input_is_scanned_once_and_converted(clamd, converter, uri):
    assert convert(uri) == CONTENT.decode()
    assert clamd.scanned == [CONTENT]
    assert converter.seen == [CONTENT]


def test_infected_input_reaches_no_parser(clamd, converter, uri, monkeypatch):
    sniff = Mock(side_effect=AssertionError("the content was sniffed"))
    monkeypatch.setattr(MarkItDown, "_get_stream_info_guesses", sniff)
    clamd.reply = b"stream: Eicar-Test-Signature FOUND\0"

    message = rejection(uri)

    assert "Input rejected by the malware scan: Eicar-Test-Signature" in message
    assert clamd.scanned == [CONTENT]
    assert converter.seen == []
    sniff.assert_not_called()


@pytest.mark.parametrize(
    "reply",
    [
        b"",
        b"stream: OK",  # not terminated, so possibly cut off
        b"stream: OK\0stream: Eicar-Test-Signature FOUND\0",
        b"stream: scan failed ERROR\0",
        b"INSTREAM size limit exceeded. ERROR\0",
        b"OK\0",
        b"PONG\0",
        b"\xff\xfe\0",
        b"x" * 10_000,
    ],
)
def test_any_other_reply_is_a_rejection(clamd, converter, uri, reply):
    clamd.reply = reply
    message = rejection(uri)
    assert "malware scanner is unavailable" in message
    assert converter.seen == []


def test_slow_scanner_is_a_rejection(clamd, converter, uri, monkeypatch):
    monkeypatch.setenv("MARKITDOWN_SCAN_TIMEOUT", "1")
    clamd.delay = 3
    started = time.monotonic()
    assert "malware scanner is unavailable" in rejection(uri)
    assert time.monotonic() - started < 3
    assert converter.seen == []


def test_unreachable_scanner_is_a_private_rejection(clamd, converter, uri):
    clamd.shutdown()
    clamd.server_close()
    message = rejection(uri)
    assert "malware scanner is unavailable" in message
    for private in ("127.0.0.1", str(clamd.port), "private-name", "Errno"):
        assert private not in message
    assert converter.seen == []


def test_input_over_the_limit_is_rejected_without_a_scan(
    clamd, converter, uri, monkeypatch
):
    monkeypatch.setenv("MARKITDOWN_SCAN_MAX_BYTES", str(len(CONTENT) - 1))
    assert "larger than the scan limit" in rejection(uri)
    assert clamd.scanned == []
    assert converter.seen == []

    monkeypatch.setenv("MARKITDOWN_SCAN_MAX_BYTES", str(len(CONTENT)))
    assert convert(uri) == CONTENT.decode()


def test_large_input_arrives_complete(clamd, tmp_path):
    content = b"0123456789abcde\n" * 20_000
    path = tmp_path / "large.txt"
    path.write_bytes(content)
    convert(path.as_uri())
    assert clamd.scanned == [content]


def test_file_changed_after_the_scan_is_not_used(clamd, tmp_path, monkeypatch):
    path = tmp_path / "sample.txt"
    path.write_bytes(CONTENT)
    scan = _scan.scan

    def scan_then_swap(data, settings):
        scan(data, settings)
        path.write_bytes(b"swapped content")

    monkeypatch.setattr(_scan, "scan", scan_then_swap)
    assert convert(path.as_uri()) == CONTENT.decode()


def test_archive_is_scanned_once_as_a_whole(clamd, tmp_path):
    path = tmp_path / "sample.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("one.txt", "first member")
        archive.writestr("two.txt", "second member")
    markdown = convert(path.as_uri())
    assert "first member" in markdown and "second member" in markdown
    assert clamd.scanned == [path.read_bytes()]


def test_nothing_is_scanned_unless_asked_for(clamd, uri, monkeypatch):
    monkeypatch.delenv("MARKITDOWN_SCAN")
    assert convert(uri) == CONTENT.decode()
    assert clamd.scanned == []


def test_unscanned_conversions_are_refused(clamd, tmp_path):
    path = tmp_path / "sample.txt"
    path.write_bytes(CONTENT)
    scanning = ScanningMarkItDown(ScanSettings(port=clamd.port))
    with pytest.raises(RuntimeError, match="outside of convert_uri"):
        scanning.convert_local(path)
    with pytest.raises(RuntimeError, match="outside of convert_uri"):
        scanning.convert_stream(io.BytesIO(CONTENT))


def test_core_without_the_scanned_methods_is_refused(monkeypatch):
    monkeypatch.delattr(MarkItDown, "_convert")
    with pytest.raises(RuntimeError, match="no _convert method"):
        ScanningMarkItDown(ScanSettings())


@pytest.mark.parametrize(
    "environ",
    [
        {"MARKITDOWN_SCAN": ""},
        {"MARKITDOWN_SCAN": "on"},
        {"MARKITDOWN_SCAN": "Required"},
        {"MARKITDOWN_SCAN": "required", "MARKITDOWN_CLAMD_HOST": ""},
        {"MARKITDOWN_SCAN": "required", "MARKITDOWN_CLAMD_PORT": "65536"},
        {"MARKITDOWN_SCAN": "required", "MARKITDOWN_SCAN_TIMEOUT": "0"},
        {"MARKITDOWN_SCAN": "required", "MARKITDOWN_SCAN_MAX_BYTES": "64M"},
    ],
)
def test_invalid_settings_stop_the_server(environ, monkeypatch):
    with pytest.raises(ScanSettingsError):
        _scan.load_scan_settings(environ)

    if sys.platform == "win32" and "" in environ.values():
        return  # Windows removes a variable that is set to an empty value.
    for name, value in environ.items():
        monkeypatch.setenv(name, value)
    process = subprocess.run(
        [sys.executable, "-m", "markitdown_mcp"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert process.returncode == 64
    assert list(environ)[-1] in process.stderr


def test_default_settings():
    assert _scan.load_scan_settings({}) is None
    assert _scan.load_scan_settings({"MARKITDOWN_SCAN": "off"}) is None
    assert _scan.load_scan_settings({"MARKITDOWN_SCAN": "required"}) == ScanSettings()
