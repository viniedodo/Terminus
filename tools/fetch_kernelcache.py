#!/usr/bin/env python3
"""Download one KernelCache member from an IPSW without fetching the whole archive."""

import argparse
import io
import json
import plistlib
import struct
import sys
import urllib.request
import zlib

UA = "terminus-kernelcache-fetch"


def http_size(url):
    request = urllib.request.Request(url, headers={"User-Agent": UA, "Range": "bytes=0-0"})
    with urllib.request.urlopen(request, timeout=60) as response:
        header = response.headers.get("Content-Range", "")
    if "/" not in header:
        raise SystemExit("IPSW server did not return a content range")
    return int(header.rsplit("/", 1)[1])


def http_range(url, start, end):
    request = urllib.request.Request(
        url, headers={"User-Agent": UA, "Range": "bytes=%d-%d" % (start, end)}
    )
    with urllib.request.urlopen(request, timeout=180) as response:
        return response.read()


def eocd(url, size):
    window = http_range(url, max(0, size - (256 * 1024)), size - 1)
    signature = b"PK\x05\x06"
    index = window.rfind(signature)
    if index < 0:
        raise SystemExit("IPSW end-of-central-directory not found")
    eocd_off = size - len(window) + index
    cd_size, cd_offset = struct.unpack_from("<II", window, index + 12)
    if cd_offset == 0xFFFFFFFF or cd_size == 0xFFFFFFFF:
        locator = window.rfind(b"PK\x06\x07")
        if locator < 0:
            raise SystemExit("IPSW zip64 locator not found")
        z64_offset = struct.unpack_from("<Q", window, locator + 8)[0]
        z64 = http_range(url, z64_offset, z64_offset + 80)
        if not z64.startswith(b"PK\x06\x06"):
            raise SystemExit("IPSW zip64 end record is malformed")
        cd_size, cd_offset = struct.unpack_from("<QQ", z64, 40)
    return cd_offset, cd_size


def central_entries(blob):
    pos = 0
    while pos + 46 <= len(blob) and blob[pos:pos + 4] == b"PK\x01\x02":
        name_len, extra_len, comment_len = struct.unpack_from("<HHH", blob, pos + 28)
        comp_size, uncomp_size = struct.unpack_from("<II", blob, pos + 20)
        local_offset = struct.unpack_from("<I", blob, pos + 42)[0]
        name = blob[pos + 46:pos + 46 + name_len]
        extra = blob[pos + 46 + name_len:pos + 46 + name_len + extra_len]
        if comp_size == 0xFFFFFFFF or local_offset == 0xFFFFFFFF or uncomp_size == 0xFFFFFFFF:
            cursor = 0
            while cursor + 4 <= len(extra):
                header_id, length = struct.unpack_from("<HH", extra, cursor)
                payload = extra[cursor + 4:cursor + 4 + length]
                if header_id == 0x0001:
                    fields = []
                    take = 0
                    for value, marker in (
                        (uncomp_size, 0xFFFFFFFF),
                        (comp_size, 0xFFFFFFFF),
                        (local_offset, 0xFFFFFFFF),
                    ):
                        if value == marker:
                            fields.append(struct.unpack_from("<Q", payload, take)[0])
                            take += 8
                        else:
                            fields.append(value)
                    uncomp_size, comp_size, local_offset = fields
                cursor += 4 + length
        method = struct.unpack_from("<H", blob, pos + 10)[0]
        yield name.decode("utf-8", "replace"), method, comp_size, uncomp_size, local_offset
        pos += 46 + name_len + extra_len + comment_len


def member(url, cd_offset, cd_size, want):
    directory = http_range(url, cd_offset, cd_offset + cd_size - 1)
    for name, method, comp_size, uncomp_size, local_offset in central_entries(directory):
        if name == want:
            return method, comp_size, uncomp_size, local_offset
    raise SystemExit("IPSW member not found: %s" % want)


def local_data_offset(url, local_offset):
    header = http_range(url, local_offset, local_offset + 30 - 1)
    if not header.startswith(b"PK\x03\x04"):
        raise SystemExit("IPSW local header is malformed")
    name_len, extra_len = struct.unpack_from("<HH", header, 26)
    return local_offset + 30 + name_len + extra_len


def read_member(url, cd_offset, cd_size, want):
    method, comp_size, _uncomp, local_offset = member(url, cd_offset, cd_size, want)
    start = local_data_offset(url, local_offset)
    blob = http_range(url, start, start + comp_size - 1)
    if method == 0:
        return blob
    if method == 8:
        return zlib.decompress(blob, -15)
    raise SystemExit("%s uses unsupported zip method %s" % (want, method))


def ipsw_url(device):
    request = urllib.request.Request(
        "https://api.appledb.dev/ios/iOS;24B156.json", headers={"User-Agent": UA}
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        payload = json.load(response)
    for source in payload.get("sources", []):
        if source.get("type") != "ipsw":
            continue
        if device not in (source.get("deviceMap") or []):
            continue
        links = source.get("links") or []
        if links and links[0].get("url"):
            return links[0]["url"]
    raise SystemExit("no 24B156 IPSW for %s" % device)


def kernel_path(manifest, board):
    identities = manifest.get("BuildIdentities") or []
    board = board.lower()
    for identity in identities:
        info = identity.get("Info") or {}
        if str(info.get("Variant", "")).startswith("Research"):
            continue
        if str(info.get("DeviceClass", "")).lower() != board:
            continue
        kernel = ((identity.get("Manifest") or {}).get("KernelCache") or {}).get("Info") or {}
        path = kernel.get("Path")
        if path:
            return path
    raise SystemExit("BuildManifest has no KernelCache for %s" % board)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--device", default="iPhone14,5")
    parser.add_argument("--board", default="D17AP")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    url = ipsw_url(args.device)
    print("ipsw", url, file=sys.stderr)
    size = http_size(url)
    print("ipsw-bytes", size, file=sys.stderr)
    cd_offset, cd_size = eocd(url, size)
    manifest_blob = read_member(url, cd_offset, cd_size, "BuildManifest.plist")
    manifest = plistlib.load(io.BytesIO(manifest_blob))
    path = kernel_path(manifest, args.board)
    print("kernel", path, file=sys.stderr)
    blob = read_member(url, cd_offset, cd_size, path)
    if len(blob) < (1 << 20) or b"bvx" not in blob[:4096]:
        raise SystemExit("downloaded kernelcache does not look like an IMG4/LZFSE image")
    with open(args.output, "wb") as handle:
        handle.write(blob)
    print("wrote", len(blob), args.output, file=sys.stderr)


if __name__ == "__main__":
    main()
