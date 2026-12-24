# Running the audio-off markitdown-mcp image

This folder holds a hardened `compose.yaml` for the published image
`ghcr.io/epsilonagentx/markitdown-mcp`. The image is the MarkItDown MCP server
built from `Dockerfile.mcp-audio-off`: audio transcription is removed and there
is no `ffmpeg`. `wav`, `mp3` and `m4a` files still convert, to their metadata
only (read with `exiftool`), without any network call.

Every input is scanned for malware with ClamAV before it is converted. The
scanner runs in its own container, see "Malware scan".

The packages are public, so no `docker login` is needed to pull them.

## Quick start

```bash
cd docs/mcp-audio-off
cp .env.example .env        # optional: the defaults already work
mkdir data                  # put the files you want converted in here
docker compose pull
docker compose up -d        # the first start downloads about 110 MB of signatures
docker compose ps           # wait for "healthy"
```

Connect an MCP client to `http://127.0.0.1:3001/mcp` (Streamable HTTP) and call
the `convert_to_markdown` tool. Files in `data/` are visible inside the
container as `file:///workdir/<name>`.

Stop and remove it with `docker compose down`.

## Settings

These settings can be changed without editing `compose.yaml`. Put them in a
`.env` file next to it (start from `.env.example`, which explains each one) or
set them in your shell; a shell value wins over `.env`. A variable that is
missing or empty uses the default. `docker compose config` shows the result
without starting anything.

| Variable | Default | Meaning |
|---|---|---|
| `MARKITDOWN_IMAGE` | the `0.1.10-r1-audio-off` tag | the image to run; run `docker compose pull` after changing it |
| `MARKITDOWN_WEB` | `off` | `off` refuses `http(s)://` fetches, `on` allows them; any other value stops the container |
| `MARKITDOWN_MCP_PORT` | `3001` | host port |
| `MARKITDOWN_BIND_IP` | `127.0.0.1` | host address the port listens on; anything but `127.0.0.1` exposes an unauthenticated server, so read "Security" first |
| `MARKITDOWN_DATA` | `./data` | host folder mounted read-only at `/workdir`; it must exist |
| `MARKITDOWN_SCAN` | `required` | `required` converts an input only if the scan found it clean, `off` converts unscanned; any other value stops the container |
| `MARKITDOWN_SCAN_BLOCK_MACROS` | `on` | reject Office files with VBA macros |
| `MARKITDOWN_SCAN_BLOCK_ENCRYPTED` | `on` | reject encrypted archives and documents |
| `MARKITDOWN_SCAN_MAX_BYTES` | `67108864` | largest input in bytes (64 MiB); a larger one is rejected; at most `134217728` (128 MiB) |
| `MARKITDOWN_SCAN_TIMEOUT` | `120` | seconds one scan may take before the input is rejected |
| `MARKITDOWN_SCAN_MAX_SIGNATURE_AGE_DAYS` | `7` | reject every input when the signatures are older than this |
| `MARKITDOWN_SCANNER_IMAGE` | the `0.1.10-r1` tag | the scanner image |
| `MARKITDOWN_SCANNER_MEM_LIMIT` | `3g` | memory limit of the scanner container |
| `MARKITDOWN_MEM_LIMIT` | `2g` | memory limit, also used as the memory-plus-swap limit |
| `MARKITDOWN_CPUS` | `2.0` | CPUs the container may use |
| `MARKITDOWN_PIDS_LIMIT` | `256` | most processes and threads at once |
| `MARKITDOWN_TMP_SIZE` | `256m` | size of the in-memory `/tmp` |
| `MARKITDOWN_RESTART` | `no` | restart policy: `no`, `unless-stopped`, `always` or `on-failure` |
| `MARKITDOWN_STOP_GRACE_PERIOD` | `15s` | wait after the stop signal before Docker kills the server |
| `MARKITDOWN_LOG_MAX_SIZE` | `10m` | size at which a log file is rotated |
| `MARKITDOWN_LOG_MAX_FILE` | `3` | number of rotated log files kept |

The user, the read-only root filesystem, the dropped capabilities and
`no-new-privileges` have no variable on purpose: they are the hardening, so
changing one means editing `compose.yaml` deliberately. `MARKITDOWN_BIND_IP` is
a variable because publishing on a VPN address is a legitimate setup, but its
default is the safe loopback address, so it is the one setting where a wrong
value in `.env` makes the server reachable by other machines.

## Which tag

| Tag | Meaning |
|---|---|
| `0.1.10-r1-audio-off` | one exact release (used in `compose.yaml`; recommended) |
| `audio-off` | moves to the newest release |
| `sha-<short>` | the build of one commit |

A version has two parts. `0.1.10` is the MarkItDown release from Microsoft that
the image contains, and `r1` is the revision of this fork: its first release on
top of that version. The next release on the same version is `0.1.10-r2`, and a
move to MarkItDown 0.1.11 starts again at `0.1.11-r1`.

Releases `0.5.0` to `0.6.1` come from an earlier numbering that did not follow
MarkItDown. They are all older than `0.1.10-r1`, although their numbers are
higher.

The scanner image, `ghcr.io/epsilonagentx/markitdown-mcp-scanner`, is released
together with the server under the same version: `0.1.10-r1` and `sha-<short>`.
Move both to the same release.

There is no `latest` tag. Each tag is a multi-architecture index with
`linux/amd64` and `linux/arm64`, and Docker pulls the one that matches the
host, so the same file works on a PC and on a Raspberry Pi 5.

To move to a new release, change the tag (or set `MARKITDOWN_IMAGE`) and run
`docker compose pull` before `docker compose up -d`. A tag that is already on
the machine is not refreshed by `up`.

To check which bytes you have, compare the registry digest with the pulled one:

```bash
docker buildx imagetools inspect ghcr.io/epsilonagentx/markitdown-mcp:0.1.10-r1-audio-off --format '{{.Manifest.Digest}}'
docker image inspect ghcr.io/epsilonagentx/markitdown-mcp:0.1.10-r1-audio-off --format '{{json .RepoDigests}}'
```

## Security

**The server has no authentication.** Anyone who can reach its port can ask it
to convert any file the container user can read, and to fetch any URL it can
reach. It also does not check the `Host` or `Origin` header of a request: a
request that names a foreign host is handled like a normal one. A web page open
in your browser could therefore try to call a server that is listening on
`127.0.0.1`. Treat the port as a local, trusted interface only.

What `compose.yaml` does about it:

| Setting | Effect |
|---|---|
| `MARKITDOWN_BIND_IP=127.0.0.1` (default) | only processes on the host itself can connect |
| `user: 65534:65534` | runs as `nobody`, not root |
| `read_only: true` and a small `tmpfs` | the container cannot change its own files |
| `cap_drop: [ALL]` and `no-new-privileges` | no Linux capabilities, no privilege gain |
| read-only bind mount at `/workdir` | the server cannot modify the files it converts |
| `mem_limit`, `cpus`, `pids_limit` | a runaway conversion cannot take the host down |
| `MARKITDOWN_SCAN=required` (default) | nothing is converted unless the malware scan found it clean (see below) |
| `MARKITDOWN_WEB=off` (default) | `http://` and `https://` fetches are refused (see below) |

`MARKITDOWN_WEB=off` only sets the standard proxy variables to a dead address,
so the server's own fetch path fails. It is a guard against accidents, not a
network boundary.

Keep secrets out of the container's environment and out of the folder you mount
at `/workdir`: the tool can read anything the container user can read.

### Malware scan

The server reads an input once, sends those bytes to the scanner, and converts
the same bytes only if the answer is "clean". This applies to `file:`, `data:`
and `http(s):` URIs. In every other case the tool call fails and nothing is
converted: malware found, scanner down, timeout, input too large, signatures
missing or too old.

Three containers take part:

| Service | Task | Network |
|---|---|---|
| `markitdown-mcp` | the server | published port, and the internal `scan` network |
| `scanner` | starts one ClamAV process per input, which ends with the scan | only the internal `scan` network, no internet |
| `signatures` | downloads new ClamAV signatures, checks once an hour | internet, never receives an input |

ClamAV loads its signatures for every scan, so no memory stays occupied in
between. On a PC a scan of a small file takes about 10 seconds and 1 GB of
memory, and the idle scanner needs about 10 MB. Inputs are scanned one at a time.

The caller sees the outcome: a rejected input is an error that gives the reason,
and a clean one adds the note `Malware scan: no known malware found.` after the
converted text. To see how long scans take on your machine:

```bash
docker compose logs markitdown-mcp | grep "Malware scan"
```

**A clean result is not a guarantee.** ClamAV finds known malware and some
suspicious structures. It does not find new or targeted malware reliably, and it
does not look for text that tries to manipulate an AI model (prompt injection):
treat converted text as untrusted input. The other settings in the table above
limit what a malicious file could do if it gets through.

The default rules are strict and also reject harmless files: every Office file
with VBA macros, everything encrypted, and archives that are nested too deeply
or contain too many files to scan completely. The first two can be relaxed with
`MARKITDOWN_SCAN_BLOCK_MACROS=off` and `MARKITDOWN_SCAN_BLOCK_ENCRYPTED=off`.

### Reaching it from another machine

Do not set `MARKITDOWN_BIND_IP` to `0.0.0.0` (every interface) or to a LAN
address: anyone on that network could then use the server. Keep the loopback
default and use one of these:

- an SSH tunnel: `ssh -L 3001:127.0.0.1:3001 user@host`, then connect to
  `http://127.0.0.1:3001/mcp` on your own machine;
- a VPN or overlay network that only your devices can join, with
  `MARKITDOWN_BIND_IP` set to the host's address on that network (not
  `0.0.0.0`);
- a reverse proxy on the host that requires authentication and rejects
  `Host` and `Origin` headers that are not yours, in front of `127.0.0.1:3001`.

## Raspberry Pi

A Raspberry Pi 5 runs 64-bit ARM, so Docker pulls the `linux/arm64` image
automatically and `compose.yaml` needs no changes. CI builds and checks that
image on native arm64 runners, but it is not tested on a Pi itself. The memory
limits in `compose.yaml` (2 GiB for the server, 3 GiB for the scanner, 2 GiB for
the signature updates) are upper bounds and fit a Pi 5 with 8 or 16 GB. After `docker compose up -d`, confirm the limits really apply on your
kernel:

```bash
docker inspect --format '{{.HostConfig.Memory}} {{.HostConfig.PidsLimit}}' markitdown-mcp-markitdown-mcp-1
```

With the default settings that prints `2147483648 256` (the values of
`MARKITDOWN_MEM_LIMIT` and `MARKITDOWN_PIDS_LIMIT`). Convert a few real files (a PDF, a `docx`,
an image) once before you depend on it, and note how long a call takes: a scan is
slower on a Pi than on a PC. If scans run into the limit, raise
`MARKITDOWN_SCAN_TIMEOUT`.

For an always-on deployment set `MARKITDOWN_RESTART=unless-stopped`, keep an eye
on the healthcheck in `docker compose ps`, and update the host operating system and
Docker as well as the image. The image only covers what is inside the
container.

## Checking a pulled image

From a checkout of this repository, the script the CI uses to check every
published image can be run against the one you pulled (`amd64` or `arm64`):

```bash
.github/scripts/verify-mcp-audio-off.sh ghcr.io/epsilonagentx/markitdown-mcp:0.1.10-r1-audio-off amd64
.github/scripts/verify-clamav-scanner.sh ghcr.io/epsilonagentx/markitdown-mcp-scanner:0.1.10-r1 amd64
```

## Troubleshooting

Start with `docker compose logs`, and `docker compose ps` for the health state.
The healthcheck allows 30 seconds for the server to start.

**`invalid mount config for type "bind": bind source path does not exist`**
The folder in `MARKITDOWN_DATA` (default `./data`) is missing. Create it or
point `MARKITDOWN_DATA` at an existing folder. The file fails on purpose
instead of letting Docker create an empty folder owned by root. A relative
`MARKITDOWN_DATA` is resolved from the folder that holds `compose.yaml`, not
from your shell's current folder, so an absolute path is the safer choice.

**The container exits at once with status 64 and
`MARKITDOWN_WEB must be on or off`**
`MARKITDOWN_WEB` has a value other than `on` or `off`, for example `true`. Fix
the value; the container refuses to start rather than guess.

**`Input rejected by the malware scan: ...`**
The name after the colon says why. `Heuristics.OLE2.ContainsMacros...` is an
Office file with macros, `Heuristics.Encrypted...` an encrypted file, and
`Heuristics.Limits.Exceeded...` a file too large or too deeply nested to scan
completely. The first two are rules you can switch off, see "Malware scan". Any
other name is a malware signature: do not open the file.

**`The malware scanner is unavailable or could not check the input`**
`docker compose logs scanner signatures` shows the reason. Common ones: the first
signature download has not finished, the signatures are older than
`MARKITDOWN_SCAN_MAX_SIGNATURE_AGE_DAYS` because the machine was off or cannot
reach `database.clamav.net`, or the scan took longer than
`MARKITDOWN_SCAN_TIMEOUT`.

**The MCP client reports a timeout**
A call now includes the scan, and inputs are scanned one at a time. Raise the
request timeout of the client.

**`docker compose up` waits for a long time, then reports that `scanner` is unhealthy**
The server only starts once the signatures are there. Check the download with
`docker compose logs signatures`, then run `docker compose up -d` again.

**The container exits at once with status 64 and `This image cannot scan inputs`**
`MARKITDOWN_IMAGE` names a release without scan support (`0.5.0` or `0.5.1`). It
would ignore the scan setting, so it is not started.

**`Could not convert stream to Markdown` (`UnsupportedFormatException`)**
The file type is not one MarkItDown converts, so nothing was attempted. This is
about the file, not the container. An arbitrary binary file produces it.

**`failed to cast to expected type`, `decoding failed`, or `invalid restart policy`**
A value in `.env` is not valid. The first two come from `docker compose config`
and `up` for a bad number or size (`MARKITDOWN_CPUS=abc`, `MARKITDOWN_MEM_LIMIT=lots`).
`invalid restart policy: unknown policy ...` appears only when the container is
created, because `docker compose config` accepts any restart text. The message
lists the allowed values.

**Port 3001 is already in use**
Set `MARKITDOWN_MCP_PORT` to a free port. The address it listens on is still
`MARKITDOWN_BIND_IP`.

**`invalid ip address: ...`**
`MARKITDOWN_BIND_IP` must be a plain IPv4 or IPv6 address. A host name such as
`localhost`, an address with a port (`127.0.0.1:3001`) and a bracketed IPv6
address (`[::1]`) are all rejected by `docker compose config`. Write IPv6 as
`::1`.

**`failed to bind host port ...` when the container starts**
The address is well formed but this machine has no interface with it, so
`docker compose config` accepts it and only `up` fails. Check the address with
`ip -brief addr`. A VPN address only exists while the VPN is up.

The hardening in `compose.yaml` (read-only root filesystem, no capabilities,
no privilege gain) did not stop any of the supported sample files in
`packages/markitdown/tests/test_files` from converting: PDF, `docx`, `pptx`,
`xlsx`, images, HTML, EPUB and others. So if one file fails, suspect the file
before the settings. If you do relax a setting to get something working, put it
back afterwards.
