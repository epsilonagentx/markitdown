#!/usr/bin/env bash
# Verify that a container image is the markitdown-mcp build WITHOUT audio
# transcription support (built from Dockerfile.mcp-audio-off).
#
# Usage: verify-mcp-audio-off.sh <image-ref> <expected-arch>
#   <image-ref>      anything `docker run` accepts, e.g. repo/name@sha256:...
#   <expected-arch>  amd64 or arm64
#
# Exits non-zero if any check fails.
set -uo pipefail

image=${1:?usage: $0 <image-ref> <amd64|arm64>}
expected_arch=${2:?usage: $0 <image-ref> <amd64|arm64>}
failures=0

pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; failures=$((failures + 1)); }

# check <description> <command...>: passes when the command exits 0.
check() {
  local description=$1
  shift
  if "$@" > /dev/null 2>&1; then pass "$description"; else fail "$description"; fi
}

# Run a command in the image, replacing its entrypoint.
in_image() { docker run --rm --entrypoint "$1" "$image" "${@:2}"; }

inspect() { docker image inspect --format "$1" "$image"; }

# --- Architecture -----------------------------------------------------------
case $expected_arch in
  amd64) expected_machine=x86_64 ;;
  arm64) expected_machine=aarch64 ;;
  *) echo "unsupported architecture: $expected_arch" >&2; exit 2 ;;
esac
check "image architecture is $expected_arch" test "$(inspect '{{.Architecture}}')" = "$expected_arch"
check "container reports machine $expected_machine" test "$(in_image uname -m)" = "$expected_machine"

# --- No audio support -------------------------------------------------------
check "ffmpeg and ffprobe are not on PATH" in_image sh -c '! command -v ffmpeg && ! command -v ffprobe'
# The single quotes are intentional: the container's shell expands the string.
# shellcheck disable=SC2016
check "no ffmpeg or libav* packages installed" \
  in_image sh -c '! dpkg-query -W -f "\${Package}\n" | grep -E "^(ffmpeg|libav|libsw)"'
for module in pydub speech_recognition; do
  check "python module $module is not installed" \
    in_image python -c "import importlib.util, sys; sys.exit(1 if importlib.util.find_spec('$module') else 0)"
done

# --- Image metadata support (exiftool) --------------------------------------
exiftool_version=$(in_image exiftool -ver 2> /dev/null || true)
# ExifTool before 12.24 has CVE-2021-22204; markitdown refuses to use it.
if [ -n "$exiftool_version" ] \
  && [ "$(printf '%s\n12.24\n' "$exiftool_version" | sort -V | head -n 1)" = "12.24" ]; then
  pass "exiftool $exiftool_version is at least 12.24"
else
  fail "exiftool version '${exiftool_version:-missing}' is at least 12.24"
fi

# End to end: convert an image in memory; ImageSize can only come from exiftool.
convert_script='
import io
from PIL import Image
from markitdown import MarkItDown
buffer = io.BytesIO()
Image.new("RGB", (8, 6)).save(buffer, "PNG")
buffer.seek(0)
text = MarkItDown().convert_stream(buffer, file_extension=".png").text_content
assert "ImageSize: 8x6" in text, text
'
check "markitdown reads image metadata through exiftool" in_image python -c "$convert_script"

# --- Runtime configuration --------------------------------------------------
check "runs as nobody (uid 65534)" test "$(in_image id -u)" = 65534
check "working directory is /workdir" test "$(in_image pwd)" = /workdir
check "entrypoint is markitdown-mcp" test "$(inspect '{{json .Config.Entrypoint}}')" = '["markitdown-mcp"]'
environment=$(inspect '{{range .Config.Env}}{{println .}}{{end}}')
for setting in EXIFTOOL_PATH=/usr/bin/exiftool MARKITDOWN_ENABLE_PLUGINS=True ORT_DISABLE_TELEMETRY=1; do
  check "environment has $setting" grep -qxF "$setting" <<< "$environment"
done
check "markitdown-mcp --help exits 0" docker run --rm "$image" --help

# --- Versions (informational, so drift between architectures is visible) ----
echo "--- installed python packages ---"
in_image python -m pip freeze 2> /dev/null || true

echo "--- result ---"
if [ "$failures" -eq 0 ]; then
  echo "all checks passed for $expected_arch"
else
  echo "$failures check(s) failed for $expected_arch"
  exit 1
fi
