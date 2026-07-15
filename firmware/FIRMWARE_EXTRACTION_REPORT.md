# Cisco Precision 60 HC9.15.0.11 firmware extraction report

## Capture and package

- Input SHA-256:     `6f8d8a7ac14f2705ced8d1f7d0922929d7078e5f4253b0f16e161b9ec54f666b`
- DORIC handshake starts at raw offset `0x0`.
- Embedded `halley.pkg` starts at raw offset `0x135`.
- The transfer inserts this ten-byte frame after every 65,536 logical package bytes:
  `84 80 07 00 01 08 01 84 80 00`
- 649 continuation frames were removed.
- Reconstructed package size: 42,595,529 bytes.
- Reconstructed package SHA-256: `7cd7e72f9bc278f2f8c33c13d146f9e55189665cb2c47450dbde0c479707a68c`.
- The package contains 26 files.
- Both legacy uImages pass their header and payload CRCs exactly.

## Extracted filesystems

- `secure.img`: 16 inodes, 7 regular files.
- `extra.img`: 293 inodes, 202 regular files.
- `apps.img`: 883 inodes, 814 regular files.
- gzipped rootfs initramfs: 3129 regular files after CPIO extraction.

## Primary reverse-engineering target

`apps.img/main.bin` is a 32-bit ARM EABI5 PIE executable, about 3.5 MiB, and is **not stripped**.
SHA-256: `e12bb8d503ad54b03bff690e54cf18d72eb4bd0aca134a9afc1d06cc5ed2c089`.

It contains complete C++ names for the DORIC implementation, including:

- `doric::Bus::processSalutation`, `processNegotiation`, `processInvocation`
- `doric::TcpServerTransport` and TLS socket handling
- `HalleyDoricServer`
- generated `HalleyControllerStub` and skeleton implementations
- generated observer and software-update interfaces
- packet serialization and deserialization routines for camera structures

The server port is loaded as literal `0x34b8` = **13496** when constructing
`doric::TcpServerTransport`. A separate networking component contains literal
`0x34b3` = **13491**.

## Recovered camera method IDs

The generated stub code directly serializes a numeric method ID. Important mappings:

| ID | Method |
|---:|---|
| 0x12 | configure(CameraConfig) |
| 0x13 | set_ptzf(CameraPositionSet) |
| 0x14 | get_status() |
| 0x15 | get_position() |
| 0x16 | get_capabilities() |
| 0x17 / 0x18 | ramp_left / ramp_right |
| 0x19 / 0x1a | ramp_up / ramp_down |
| 0x1b–0x1e | diagonal ramp movements |
| 0x1f | ramp_pt_stop() |
| 0x20 | pan_tilt_reset() |
| 0x21 / 0x22 | ramp_zoom_in / ramp_zoom_out |
| 0x23 | ramp_zoom_stop() |
| 0x24 | zoom_reset() |
| 0x25 / 0x26 | focus_near / focus_far |
| 0x27 | focus_stop() |
| 0x28 | focus_reset() |
| 0x29 | focus_trigger_auto() |
| 0x2b / 0x2c | power_on / power_off |

The complete 77-method map is in `doric_method_ids.csv`.

## Reproduction

1. Run `doric_unpack.py doric_session.bin output`.
2. Run `squashfs_extract.py` on `secure.img`, `extra.img`, and `apps.img`.
3. Strip the 64-byte uImage header from `rootfs`, decompress the gzip payload,
   then extract the resulting newc CPIO archive.
