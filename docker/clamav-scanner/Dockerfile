# Malware scanner for the markitdown-mcp server: ClamAV plus a small listener that
# runs one clamscan process per request, so nothing large stays in memory.
#
#   docker build docker/clamav-scanner
#
# The image contains no signatures. The same image downloads them when it is
# started with the `freshclam` command below, into a volume at /var/lib/clamav:
#
#   scanner (default)   python3 /opt/scanner/scanner.py
#   signature updates   freshclam --daemon --foreground --stdout \
#                         --config-file=/opt/scanner/freshclam.conf
#
# See docs/mcp-audio-off/compose.yaml for both, with a hardened runtime.
#
# clamav/clamav is published for amd64 only. clamav/clamav-debian also has arm64.
FROM clamav/clamav-debian:1.5_base

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 \
    && rm -rf /var/lib/apt/lists/*

COPY scanner.py freshclam.conf /opt/scanner/

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# uid and gid of the clamav user, which owns /var/lib/clamav.
USER 1000:1000

# Replaces the entrypoint of the base image, which has to start as root, and its
# healthcheck, which expects a running clamd.
ENTRYPOINT []
HEALTHCHECK NONE
CMD ["python3", "/opt/scanner/scanner.py"]
