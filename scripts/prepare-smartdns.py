#!/usr/bin/env python3
"""Download and verify the pinned official static-pie aarch64 SmartDNS binary.

Used by OpenUI for Local DNS (DoH) and optional WireGuard Remote DNS (DoH).
No opkg, UCI, or init.d changes; deploys as /data/bin/smartdns.
"""
import argparse
import hashlib
from pathlib import Path
import urllib.request

VERSION = 'Release48.5'
BUILD = '1.2026.11.20-0147'
URL = f'https://github.com/pymumu/smartdns/releases/download/{VERSION}/smartdns-aarch64'
SHA256 = '024f8c876ad2519f14e032168efa88516a0937fb9f4d96783c7192ef08564668'
LIMIT = 16 * 1024 * 1024


def check_elf(data: bytes) -> None:
    if len(data) < 64 or data[:6] != b'\x7fELF\x02\x01' or int.from_bytes(data[18:20], 'little') != 183:
        raise SystemExit('smartdns output is not an aarch64 ELF64 executable')
    if b'/lib/ld-' in data[:4096]:
        raise SystemExit('smartdns output is dynamically linked')


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', default='build/smartdns/smartdns')
    parser.add_argument('--no-verify', action='store_true', help='accept a checksum other than SHA256')
    args = parser.parse_args()
    path = Path(args.output).resolve()
    if path.is_file() and not args.no_verify:
        existing = path.read_bytes()
        if len(existing) <= LIMIT and hashlib.sha256(existing).hexdigest() == SHA256:
            check_elf(existing)
            path.chmod(0o700)
            path.with_name(path.name + '.sha256').write_text(f'{SHA256}  {path.name}\n')
            size = len(existing) / (1024 * 1024)
            print(f'Cached SmartDNS {VERSION} ({BUILD}) -> {path} [{size:.2f} MiB, sha256 {SHA256}]')
            return
    request = urllib.request.Request(URL, headers={'User-Agent': 'openui-prepare-smartdns'})
    with urllib.request.urlopen(request, timeout=60) as response:
        data = response.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise SystemExit(f'SmartDNS download exceeds {LIMIT // (1024 * 1024)} MiB')
    check_elf(data)
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA256 and not args.no_verify:
        raise SystemExit(f'SmartDNS checksum {digest} does not match the pinned {SHA256}')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(0o700)
    path.with_name(path.name + '.sha256').write_text(f'{digest}  {path.name}\n')
    size = len(data) / (1024 * 1024)
    print(f'Verified SmartDNS {VERSION} ({BUILD}) -> {path} [{size:.2f} MiB, sha256 {digest}]')


if __name__ == '__main__':
    main()
