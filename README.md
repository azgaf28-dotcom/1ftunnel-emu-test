# 1FTunnel native library emulation test

This repository runs the 1FTunnel `libdnstt-arm64-v8a.so` fork of
`dnstt-client` in GitHub Actions using QEMU user-mode with an official
Android 9 (API 28) ARM64 bionic rootfs extracted from Google's public
`arm64-v8a-28_r02.zip` system image.

## What is tested

Both binaries are run with `-h`:

- `libdnstt-arm64-v8a.so` (original)
- `patched-libdnstt-arm64-v8a.so` (single-instruction bypass of the
  `noise.init.0` sandbox/signer gate at VA `0x6ea54c`)

## Expected result

- Original: exits with code `1` and prints `1FTunnel authorization failed`.
- Patched: exits with code `0`, prints the normal usage text, and does not
  print the authorization error.
