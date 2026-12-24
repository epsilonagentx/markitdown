"""Scan the input of a conversion for malware before anything parses it.

The bytes behind a URI are sent to a scanner that speaks the INSTREAM command of
the ClamAV daemon (clamd). Only an explicit "clean" reply lets the conversion
continue. Every other outcome, including a scanner that cannot be reached,
rejects the input.
"""

import io
import logging
import os
import re
import socket
import struct
import time
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, BinaryIO, List, Mapping, Optional

from markitdown import DocumentConverterResult, MarkItDown, StreamInfo

logger = logging.getLogger(__name__)

_CHUNK_BYTES = 64 * 1024
_CONNECT_TIMEOUT = 10.0
_MAX_REPLY_BYTES = 4096
_UNAVAILABLE = (
    "The malware scanner is unavailable or could not check the input. "
    "Nothing was converted."
)


class ScanSettingsError(Exception):
    """The scan settings in the environment are invalid."""


class ScanError(Exception):
    """The input was not found clean. The message is safe to show to clients."""


@dataclass(frozen=True)
class ScanSettings:
    host: str = "127.0.0.1"
    port: int = 3310
    timeout: float = 120
    max_bytes: int = 64 * 1024 * 1024


def load_scan_settings(
    environ: Mapping[str, str] = os.environ,
) -> Optional[ScanSettings]:
    """Read the scan settings, or return None when scanning is off."""
    mode = environ.get("MARKITDOWN_SCAN", "off")
    if mode == "off":
        return None
    if mode != "required":
        raise ScanSettingsError(f"MARKITDOWN_SCAN must be off or required, got: {mode}")

    def positive_integer(name: str, default: int) -> int:
        value = environ.get(name, str(default))
        if not re.fullmatch(r"[0-9]{1,18}", value) or int(value) == 0:
            raise ScanSettingsError(f"{name} must be a positive integer, got: {value}")
        return int(value)

    port = positive_integer("MARKITDOWN_CLAMD_PORT", ScanSettings.port)
    if port > 65535:
        raise ScanSettingsError(f"MARKITDOWN_CLAMD_PORT is not a port: {port}")
    host = environ.get("MARKITDOWN_CLAMD_HOST", ScanSettings.host)
    if not host:
        raise ScanSettingsError("MARKITDOWN_CLAMD_HOST must not be empty")
    return ScanSettings(
        host=host,
        port=port,
        timeout=positive_integer("MARKITDOWN_SCAN_TIMEOUT", int(ScanSettings.timeout)),
        max_bytes=positive_integer("MARKITDOWN_SCAN_MAX_BYTES", ScanSettings.max_bytes),
    )


def scan(data: bytes, settings: ScanSettings) -> None:
    """Return if the scanner reports the data as clean, otherwise raise ScanError."""
    started = time.monotonic()
    try:
        reply = _instream(data, settings)
    except OSError as exc:
        logger.warning("Malware scan failed: %r", exc)
        raise ScanError(_UNAVAILABLE) from exc

    if reply == b"stream: OK\0":
        seconds = time.monotonic() - started
        logger.info("Malware scan clean: %d bytes in %.1f s", len(data), seconds)
        return
    infected = re.fullmatch(rb"stream: ([\x21-\x7e]{1,200}) FOUND\0", reply)
    if infected:
        signature = infected[1].decode("ascii")
        logger.warning("Malware scan rejected an input: %s", signature)
        raise ScanError(f"Input rejected by the malware scan: {signature}")
    logger.warning("Malware scan failed, unexpected reply: %r", reply)
    raise ScanError(_UNAVAILABLE)


def _instream(data: bytes, settings: ScanSettings) -> bytes:
    deadline = time.monotonic() + settings.timeout

    def remaining() -> float:
        seconds = deadline - time.monotonic()
        if seconds <= 0:
            raise TimeoutError("the scan took too long")
        return seconds

    with socket.create_connection(
        (settings.host, settings.port), timeout=min(_CONNECT_TIMEOUT, remaining())
    ) as connection:

        def send(payload: bytes) -> None:
            connection.settimeout(remaining())
            connection.sendall(payload)

        send(b"zINSTREAM\0")
        for start in range(0, len(data), _CHUNK_BYTES):
            chunk = data[start : start + _CHUNK_BYTES]
            send(struct.pack("!I", len(chunk)) + chunk)
        send(struct.pack("!I", 0))

        reply = b""
        while not reply.endswith(b"\0") and len(reply) < _MAX_REPLY_BYTES:
            connection.settimeout(remaining())
            received = connection.recv(_MAX_REPLY_BYTES)
            if not received:
                break
            reply += received
        return reply


@dataclass
class _Input:
    """The input of one convert_uri call."""

    scanned: Optional[io.BytesIO] = None
    converting: bool = False


_current_input: ContextVar[Optional[_Input]] = ContextVar(
    "markitdown_mcp_scan_input", default=None
)


class ScanningMarkItDown(MarkItDown):
    """A MarkItDown whose convert_uri scans the input before converting it.

    MarkItDown sends the bytes of every kind of URI through two methods:
    _get_stream_info_guesses, the first code to look at them, and _convert. The
    first is overridden to scan the bytes, the second to convert exactly the
    bytes that were scanned, so a file cannot be swapped in between.
    """

    def __init__(self, settings: ScanSettings, **kwargs: Any) -> None:
        # Without these methods the overrides below would never be called.
        for name in ("_get_stream_info_guesses", "_convert"):
            if not callable(getattr(MarkItDown, name, None)):
                raise RuntimeError(f"cannot scan: markitdown has no {name} method")
        super().__init__(**kwargs)
        self._scan_settings = settings

    def convert_uri(self, uri: str, **kwargs: Any) -> DocumentConverterResult:
        token = _current_input.set(_Input())
        try:
            return super().convert_uri(uri, **kwargs)
        finally:
            _current_input.reset(token)

    def _get_stream_info_guesses(
        self, file_stream: BinaryIO, base_guess: StreamInfo
    ) -> List[StreamInfo]:
        current = _require_input()
        if not current.converting:
            limit = self._scan_settings.max_bytes
            data = file_stream.read(limit + 1)
            if len(data) > limit:
                raise ScanError(
                    f"Input rejected: it is larger than the scan limit of {limit} bytes."
                )
            scan(data, self._scan_settings)
            file_stream = current.scanned = io.BytesIO(data)
        # Otherwise this is a member of an archive that was scanned as a whole.
        return super()._get_stream_info_guesses(
            file_stream=file_stream, base_guess=base_guess
        )

    def _convert(
        self, *, file_stream: BinaryIO, stream_info_guesses: List[StreamInfo], **kwargs
    ) -> DocumentConverterResult:
        current = _require_input()
        if not current.converting:
            if current.scanned is None:
                raise RuntimeError("refusing to convert an input that was not scanned")
            file_stream = current.scanned
            current.converting = True
        return super()._convert(
            file_stream=file_stream, stream_info_guesses=stream_info_guesses, **kwargs
        )


def _require_input() -> _Input:
    current = _current_input.get()
    if current is None:
        raise RuntimeError("refusing to convert outside of convert_uri")
    return current
