#!/usr/bin/env bash
# Verify the malware scanner image (built from docker/clamav-scanner) by scanning
# real samples with real signatures and no network.
#
# Usage: verify-clamav-scanner.sh <image-ref> <expected-arch>
#   <image-ref>      anything `docker run` accepts, e.g. repo/name@sha256:...
#   <expected-arch>  amd64 or arm64
#
# The signatures are copied from the official ClamAV image, which ships with a set,
# so that CI does not download from the rate-limited signature servers.
#
# Exits non-zero if any check fails.
set -euo pipefail

image=${1:?usage: $0 <image-ref> <amd64|arm64>}
expected_arch=${2:?usage: $0 <image-ref> <amd64|arm64>}
signature_image=clamav/clamav-debian:stable
name=clamav-scanner-check-$$

cleanup() {
  docker rm -f "$name" > /dev/null 2>&1 || true
  docker volume rm "$name" > /dev/null 2>&1 || true
}
trap cleanup EXIT

test "$(docker image inspect --format '{{.Architecture}}' "$image")" = "$expected_arch"
echo "PASS  image architecture is $expected_arch"
test "$(docker run --rm --network none "$image" id -u)" = 1000
echo "PASS  runs as clamav (uid 1000)"
docker run --rm --network none "$image" sh -c '! ls /var/lib/clamav | grep -E "\.c[vl]d$"'
echo "PASS  contains no signatures"

# The volume starts out as a copy of the signatures in the image.
docker run --rm --network none --entrypoint true -v "$name:/var/lib/clamav" "$signature_image"

# The runtime of docs/mcp-audio-off/compose.yaml. The age limit is wider because
# the signatures are as old as the image they come from.
docker run -d --name "$name" --init --network none --read-only \
  --tmpfs /tmp:size=1g,mode=1777,nosuid,nodev,noexec \
  --cap-drop ALL --security-opt no-new-privileges:true \
  --memory 3g --memory-swap 3g --pids-limit 64 \
  -e SCANNER_MAX_SIGNATURE_AGE_DAYS=90 \
  -v "$name:/var/lib/clamav:ro" "$image" > /dev/null

if ! docker exec -i "$name" python3 - << 'PYTHON'
import io, socket, struct, sys, time, zipfile

EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-" + b"STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def ask(request):
    with socket.create_connection(("127.0.0.1", 3310), timeout=180) as connection:
        connection.sendall(request)
        reply = b""
        while data := connection.recv(1024):
            reply += data
        return reply.rstrip(b"\0").decode()


def scan(content):
    frame = struct.pack("!I", len(content)) + content if content else b""
    return ask(b"zINSTREAM\0" + frame + bytes(4))


def archive(name, content):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as file:
        file.writestr(name, content)
    return buffer.getvalue()


def nested(content, depth):
    for _ in range(depth):
        content = archive("inner.zip", content)
    return content


# Mark the only member as encrypted, in its local and its central header.
encrypted = bytearray(archive("secret.txt", b"secret"))
encrypted[6] |= 1
encrypted[encrypted.index(b"PK\x01\x02") + 8] |= 1

for _ in range(50):
    try:
        if ask(b"zPING\0") == "PONG":
            break
    except OSError:
        pass
    time.sleep(0.2)
else:
    sys.exit("FAIL  the scanner does not answer")

failures = 0
for description, content, expected in (
    ("clean text", b"hello world\n", "stream: OK"),
    ("empty input", b"", "stream: OK"),
    ("clean archive", archive("a.txt", b"hello"), "stream: OK"),
    ("EICAR test file", EICAR, "stream: Eicar"),
    ("EICAR in an archive", nested(archive("e.txt", EICAR), 2), "stream: Eicar"),
    ("too deeply nested archive", nested(b"x", 30), "stream: Heuristics.Limits."),
    ("encrypted archive", bytes(encrypted), "stream: Heuristics.Encrypted."),
    ("input over the size limit", bytes(64 * 1024 * 1024 + 1), "INSTREAM size"),
):
    started = time.monotonic()
    try:
        reply = scan(content)
    except ConnectionError:
        # The listener hangs up without reading an input that is too large.
        reply = "INSTREAM size (connection closed)" if len(content) > 2**26 else ""
    clean = reply == "stream: OK"
    passed = reply.startswith(expected) and clean == (expected == "stream: OK")
    failures += not passed
    print(
        f"{'PASS' if passed else 'FAIL'}  {description}: {reply or 'no reply'}"
        f" ({time.monotonic() - started:.1f} s)",
        flush=True,
    )
sys.exit(1 if failures else 0)
PYTHON
then
  echo "--- scanner log ---"
  docker logs "$name"
  exit 1
fi
echo "all checks passed for $expected_arch"
