#!/usr/bin/env python3
"""
patch_1ftunnel.py - bypass the native "1FTunnel authorization failed" gate
in the 1FTunnel fork of dnstt-client (libdnstt-*.so).

What this changes
-------------------
In package `noise`, function `noise.init.0`, the branch right after
`noise.scOwnsSandbox` is replaced with an unconditional jump directly to
the static-key reconstruction path.  As a result the embedded (obfuscated)
32-byte static key is reconstructed at runtime without requiring:
  * the 1FTunnel app sandbox (uid >= 10000, app data dir owned by uid), and
  * the APK signer hash check in `noise.scHostCertAccepted`.

The key material itself is NOT printed or extracted by this script.

Usage
-----
    python3 patch_1ftunnel.py libdnstt-arm64-v8a.so patched-arm64.so
    python3 patch_1ftunnel.py libdnstt-armeabi-v7a.so patched-arm32.so

The script verifies the original instruction bytes before patching and
refuses to touch a file that does not match the known build.
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path

PATCHES = {
    "arm64": {
        "machine": 183,  # EM_AARCH64
        "va": 0x6EA54C,
        "offset": 0x6E654C,
        "old": 0x36000100,  # tbz w0, #0, 0x6ea56c
        "new": 0x1400000B,  # b   0x6ea578
        "old_asm": "tbz w0, #0, 0x6ea56c",
        "new_asm": "b 0x6ea578",
    },
    "arm32": {
        "machine": 40,  # EM_ARM
        "va": 0x6E8E3C,
        "offset": 0x6E4E3C,
        "old": 0x0A00000F,  # beq 0x6e8e80
        "new": 0xEA000010,  # b   0x6e8e84
        "old_asm": "beq 0x6e8e80",
        "new_asm": "b 0x6e8e84",
    },
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def detect_arch(data: bytes) -> str:
    if len(data) < 0x40 or data[:4] != b"\x7fELF":
        raise SystemExit("[-] not an ELF file")
    ei_class = data[4]
    e_machine = struct.unpack_from("<H", data, 18)[0]
    if ei_class == 2 and e_machine == PATCHES["arm64"]["machine"]:
        return "arm64"
    if ei_class == 1 and e_machine == PATCHES["arm32"]["machine"]:
        return "arm32"
    raise SystemExit(
        f"[-] unsupported ELF (class={ei_class}, machine={e_machine}); "
        "expected arm64-v8a or armeabi-v7a"
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("input", type=Path)
    ap.add_argument("output", type=Path)
    args = ap.parse_args()

    data = bytearray(args.input.read_bytes())
    arch = detect_arch(data)
    p = PATCHES[arch]

    if len(data) < p["offset"] + 4:
        raise SystemExit("[-] file too small for patch offset")

    cur = struct.unpack_from("<I", data, p["offset"])[0]
    print(f"[*] arch        : {arch}")
    print(f"[*] input       : {args.input}")
    print(f"[*] sha256 in   : {sha256(data)}")
    print(f"[*] patch VA    : {p['va']:#x}")
    print(f"[*] patch off   : {p['offset']:#x}")
    print(f"[*] instruction : {cur:#010x} ({p['old_asm']})")

    if cur != p["old"]:
        raise SystemExit(
            "[-] unexpected instruction bytes; this is not the known build "
            f"(expected {p['old']:#010x}, got {cur:#010x})"
        )

    struct.pack_into("<I", data, p["offset"], p["new"])
    args.output.write_bytes(data)

    print(f"[+] patched with: {p['new']:#010x} ({p['new_asm']})")
    print(f"[*] output      : {args.output}")
    print(f"[*] sha256 out  : {sha256(data)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
