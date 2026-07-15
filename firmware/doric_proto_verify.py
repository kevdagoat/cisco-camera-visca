#!/usr/bin/env python3
"""Verify and inspect a Cisco Precision 60 DORIC client stream.

This parser targets the decrypted application stream represented by
``doric_session.bin`` from the cisco-camera-control repository. It does not
parse TLS records or PCAP files.

It validates:
  * DORIC salutation and type negotiation
  * length-prefixed frame boundaries through EOF
  * SoftwareUpdater invocation envelopes
  * the complete halley.pkg upload sequence
  * reconstructed upload size and SHA-256

It also exposes encoding helpers useful for building HalleyController frames.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

SALUTATION = b"DORIC\n\x1b"

TYPE_HASHES = {
    "SoftwareUpdater": "142176358c1ef069ced27be3c1d796929737dbb56b479a29fcea1be6200bccfb",
    "HalleyController": "2b2f251870aabde90fb7bd0427fe762feba01c4f41dbb48aa6c3e2af32592110",
    "HalleyObserver": "4d5a6de53873433a3088fb770e5651f0b5a5eca3cf7f0845f8d8061fc0382905",
    "SoftwareUpdateObserver": "9bab1c04b4bb64fd14210e47561c87ca88d251ede373fe956452e729e314092c",
}
HASH_TO_NAME = {bytes.fromhex(value): name for name, value in TYPE_HASHES.items()}

SOFTWARE_UPDATER_METHODS = {
    1: "subscribe",
    2: "check_upgrade",
    3: "start_download",
    4: "pause_download",
    5: "resume_download",
    6: "start_install",
    7: "start_upload",
    8: "upload_chunk",
    9: "end_upload",
}

HALLEY_CONTROLLER_METHODS = {
    1: "subscribe",
    2: "pan_tilt_optical_digital",
    3: "pan_tilt_optical_digital_step",
    4: "set_focus_distance",
    5: "hunter_crop",
    6: "enable_hunter_mode",
    7: "disable_hunter_mode",
    8: "osd_show_text",
    9: "osd_draw_square",
    10: "osd_clear",
    11: "set_system_led",
    12: "set_call_led",
    13: "convert_preset_motor_positions_to_angles_and_zoom",
    14: "enable_speakertrack_mode",
    15: "disable_speakertrack_mode",
    16: "start_facedetection",
    17: "reboot",
    18: "configure",
    19: "set_ptzf",
    20: "get_status",
    21: "get_position",
    22: "get_capabilities",
    23: "ramp_left",
    24: "ramp_right",
    25: "ramp_up",
    26: "ramp_down",
    27: "ramp_up_left",
    28: "ramp_up_right",
    29: "ramp_down_left",
    30: "ramp_down_right",
    31: "ramp_pt_stop",
    32: "pan_tilt_reset",
    33: "ramp_zoom_in",
    34: "ramp_zoom_out",
    35: "ramp_zoom_stop",
    36: "zoom_reset",
    37: "focus_near",
    38: "focus_far",
    39: "focus_stop",
    40: "focus_reset",
    41: "focus_trigger_auto",
    42: "focus_logging",
    43: "power_on",
    44: "power_off",
}


class ProtocolError(ValueError):
    """Raised when a stream violates the recovered DORIC format."""


def encode_uvar(value: int) -> bytes:
    """Encode an unsigned integer as a big-endian base-128 varint."""
    if value < 0:
        raise ValueError("uvar cannot encode a negative value")
    if value == 0:
        return b"\x00"
    groups: list[int] = []
    while value:
        groups.append(value & 0x7F)
        value >>= 7
    groups.reverse()
    for index in range(len(groups) - 1):
        groups[index] |= 0x80
    return bytes(groups)


def decode_uvar(data: bytes | memoryview, offset: int = 0) -> tuple[int, int]:
    """Decode a big-endian base-128 varint, returning (value, new_offset)."""
    value = 0
    for _ in range(10):
        if offset >= len(data):
            raise ProtocolError("truncated unsigned varint")
        byte = data[offset]
        offset += 1
        value = (value << 7) | (byte & 0x7F)
        if not (byte & 0x80):
            return value, offset
    raise ProtocolError("unsigned varint is too long")


def encode_svar(value: int) -> bytes:
    """Encode DORIC's signed sign-magnitude, big-endian base-128 varint.

    The first byte has six magnitude bits, a sign bit (0x40), and a continuation
    bit (0x80). Every continuation byte has seven magnitude bits.
    """
    negative = value < 0
    magnitude = abs(value)

    # The first byte can carry six bits; subsequent bytes carry seven.
    groups: list[int] = []
    while magnitude >= 0x40:
        groups.append(magnitude & 0x7F)
        magnitude >>= 7
    first = magnitude | (0x40 if negative else 0)
    groups.reverse()
    if not groups:
        return bytes([first])

    output = bytearray([first | 0x80])
    for index, group in enumerate(groups):
        if index != len(groups) - 1:
            group |= 0x80
        output.append(group)
    return bytes(output)


def decode_svar(data: bytes | memoryview, offset: int = 0) -> tuple[int, int]:
    """Decode DORIC's custom signed varint, returning (value, new_offset)."""
    if offset >= len(data):
        raise ProtocolError("truncated signed varint")
    byte = data[offset]
    offset += 1
    negative = bool(byte & 0x40)
    magnitude = byte & 0x3F
    count = 1
    while byte & 0x80:
        if offset >= len(data):
            raise ProtocolError("truncated signed varint continuation")
        byte = data[offset]
        offset += 1
        count += 1
        if count > 10:
            raise ProtocolError("signed varint is too long")
        magnitude = (magnitude << 7) | (byte & 0x7F)
    return (-magnitude if negative else magnitude), offset


def encode_bool(value: bool) -> bytes:
    return b"\x01" if value else b"\x00"


def decode_bool(data: bytes | memoryview, offset: int = 0) -> tuple[bool, int]:
    if offset >= len(data):
        raise ProtocolError("truncated bool")
    return bool(data[offset]), offset + 1


def encode_float(value: float) -> bytes:
    return struct.pack(">f", value)


def decode_float(data: bytes | memoryview, offset: int = 0) -> tuple[float, int]:
    if offset + 4 > len(data):
        raise ProtocolError("truncated float")
    return struct.unpack_from(">f", data, offset)[0], offset + 4


def encode_blob(value: bytes) -> bytes:
    return encode_uvar(len(value)) + value


def encode_string(value: str) -> bytes:
    return encode_blob(value.encode("utf-8"))


def decode_blob(data: bytes | memoryview, offset: int = 0) -> tuple[bytes, int]:
    length, offset = decode_uvar(data, offset)
    end = offset + length
    if end > len(data):
        raise ProtocolError(f"truncated blob: need {length} bytes")
    return bytes(data[offset:end]), end


def decode_string(data: bytes | memoryview, offset: int = 0) -> tuple[str, int]:
    raw, offset = decode_blob(data, offset)
    return raw.decode("utf-8", errors="strict"), offset


def encode_frame(body: bytes) -> bytes:
    return encode_uvar(len(body)) + body


def encode_invocation(
    service_type_id: int,
    object_id: int,
    method_id: int,
    parameters: bytes = b"",
) -> bytes:
    body = (
        encode_uvar(service_type_id)
        + encode_uvar(object_id)
        + encode_uvar(method_id)
        + parameters
    )
    return encode_frame(body)


def build_halley_command(method_id: int, parameters: bytes = b"", object_id: int = 1) -> bytes:
    """Build a HalleyController invocation for this negotiated type set."""
    return encode_invocation(1, object_id, method_id, parameters)


def encode_camera_position_set(
    pan: tuple[int, bool],
    tilt: tuple[int, bool],
    zoom: tuple[int, bool],
    focus: tuple[int, bool],
) -> bytes:
    output = bytearray()
    for value, present in (pan, tilt, zoom, focus):
        output.extend(encode_svar(value))
        output.extend(encode_bool(present))
    return bytes(output)


@dataclass(frozen=True)
class Frame:
    index: int
    raw_offset: int
    prefix_size: int
    body_size: int
    body_offset: int
    end_offset: int
    body: bytes


class Reader:
    def __init__(self, data: bytes | memoryview):
        self.data = data
        self.offset = 0

    @property
    def remaining(self) -> int:
        return len(self.data) - self.offset

    def uvar(self) -> int:
        value, self.offset = decode_uvar(self.data, self.offset)
        return value

    def svar(self) -> int:
        value, self.offset = decode_svar(self.data, self.offset)
        return value

    def boolean(self) -> bool:
        value, self.offset = decode_bool(self.data, self.offset)
        return value

    def blob(self) -> bytes:
        value, self.offset = decode_blob(self.data, self.offset)
        return value

    def string(self) -> str:
        value, self.offset = decode_string(self.data, self.offset)
        return value

    def require_end(self, context: str) -> None:
        if self.remaining:
            raise ProtocolError(
                f"{context}: {self.remaining} unconsumed byte(s) at body offset {self.offset}"
            )


def parse_frames(stream: bytes) -> list[Frame]:
    if not stream.startswith(SALUTATION):
        raise ProtocolError(
            f"missing salutation {SALUTATION!r}; got {stream[:len(SALUTATION)]!r}"
        )

    frames: list[Frame] = []
    offset = len(SALUTATION)
    index = 0
    view = memoryview(stream)
    while offset < len(stream):
        body_size, body_offset = decode_uvar(view, offset)
        end_offset = body_offset + body_size
        if end_offset > len(stream):
            raise ProtocolError(
                f"frame {index}: body extends past EOF "
                f"({end_offset} > {len(stream)})"
            )
        frames.append(
            Frame(
                index=index,
                raw_offset=offset,
                prefix_size=body_offset - offset,
                body_size=body_size,
                body_offset=body_offset,
                end_offset=end_offset,
                body=bytes(view[body_offset:end_offset]),
            )
        )
        offset = end_offset
        index += 1

    if offset != len(stream):
        raise ProtocolError("frame parser did not terminate at EOF")
    return frames


def parse_hash_set(reader: Reader) -> list[bytes]:
    count = reader.uvar()
    return [reader.blob() for _ in range(count)]


def parse_negotiation(body: bytes) -> dict[str, Any]:
    reader = Reader(body)
    receive_hashes = parse_hash_set(reader)
    transmit_hashes = parse_hash_set(reader)
    reader.require_end("type negotiation")

    def describe(values: Iterable[bytes]) -> list[dict[str, str]]:
        return [
            {
                "name": HASH_TO_NAME.get(value, "unknown"),
                "sha256_like_id": value.hex(),
            }
            for value in values
        ]

    return {
        "receive_types_in_wire_order": describe(receive_hashes),
        "transmit_types_in_wire_order": describe(transmit_hashes),
    }


def parse_invocation(body: bytes) -> tuple[int, int, int, Reader]:
    reader = Reader(body)
    service_type_id = reader.uvar()
    object_id = reader.uvar()
    method_id = reader.uvar()
    return service_type_id, object_id, method_id, reader


def decode_software_updater(frame: Frame) -> dict[str, Any]:
    service_type_id, object_id, method_id, reader = parse_invocation(frame.body)
    if service_type_id != 0:
        raise ProtocolError(
            f"frame {frame.index}: expected SoftwareUpdater service type 0, "
            f"got {service_type_id}"
        )

    result: dict[str, Any] = {
        "frame_index": frame.index,
        "raw_offset": frame.raw_offset,
        "body_size": frame.body_size,
        "prefix_size": frame.prefix_size,
        "service_type_id": service_type_id,
        "object_id": object_id,
        "method_id": method_id,
        "method": SOFTWARE_UPDATER_METHODS.get(method_id, f"unknown_{method_id}"),
    }

    if method_id == 1:  # subscribe
        result["observer_object_id"] = reader.uvar()
    elif method_id == 2:  # check_upgrade(vector<SoftwareInfo>)
        count = reader.uvar()
        software = []
        for _ in range(count):
            software.append({"name": reader.string(), "value": reader.string()})
        result["software"] = software
    elif method_id == 3:
        result["arguments"] = [reader.string() for _ in range(5)]
    elif method_id in (4, 5, 6):
        result["version_or_identifier"] = reader.string()
    elif method_id == 7:  # start_upload
        result["upload_id"] = reader.svar()
        result["path"] = reader.string()
        result["total_size"] = reader.svar()
    elif method_id == 8:  # upload_chunk
        result["upload_id"] = reader.svar()
        chunk = reader.blob()
        result["chunk_size"] = len(chunk)
        result["chunk"] = chunk
    elif method_id == 9:  # end_upload
        result["upload_id"] = reader.svar()
        result["version"] = reader.string()
    else:
        result["undecoded_parameters_hex"] = bytes(reader.data[reader.offset:]).hex()
        reader.offset = len(reader.data)

    reader.require_end(f"SoftwareUpdater.{result['method']} frame {frame.index}")
    return result


def verify_capture(path: Path, reconstructed_output: Path | None = None) -> dict[str, Any]:
    stream = path.read_bytes()
    stream_sha = hashlib.sha256(stream).hexdigest()
    frames = parse_frames(stream)
    if not frames:
        raise ProtocolError("no DORIC frames found")

    negotiation = parse_negotiation(frames[0].body)

    invocations: list[dict[str, Any]] = []
    chunks: list[bytes] = []
    method_counts: Counter[str] = Counter()
    start_upload: dict[str, Any] | None = None
    end_upload: dict[str, Any] | None = None
    start_install: dict[str, Any] | None = None

    for frame in frames[1:]:
        decoded = decode_software_updater(frame)
        method_counts[decoded["method"]] += 1
        if decoded["method"] == "upload_chunk":
            chunks.append(decoded.pop("chunk"))
        elif decoded["method"] == "start_upload":
            start_upload = decoded
        elif decoded["method"] == "end_upload":
            end_upload = decoded
        elif decoded["method"] == "start_install":
            start_install = decoded
        invocations.append(decoded)

    if start_upload is None:
        raise ProtocolError("capture contains no start_upload")
    if end_upload is None:
        raise ProtocolError("capture contains no end_upload")
    if start_install is None:
        raise ProtocolError("capture contains no start_install")

    reconstructed = b"".join(chunks)
    reconstructed_sha = hashlib.sha256(reconstructed).hexdigest()
    expected_size = start_upload["total_size"]
    if len(reconstructed) != expected_size:
        raise ProtocolError(
            f"reassembled upload size mismatch: {len(reconstructed)} != {expected_size}"
        )

    upload_ids = {
        item.get("upload_id")
        for item in invocations
        if "upload_id" in item
    }
    if upload_ids != {start_upload["upload_id"]}:
        raise ProtocolError(f"inconsistent upload IDs: {sorted(upload_ids)}")

    if reconstructed_output is not None:
        reconstructed_output.parent.mkdir(parents=True, exist_ok=True)
        reconstructed_output.write_bytes(reconstructed)

    chunk_sizes = [item["chunk_size"] for item in invocations if item["method"] == "upload_chunk"]
    full_chunk_counts = Counter(chunk_sizes)

    # Exact expectations for the uploaded reference capture. These assertions are
    # intentionally explicit so the script acts as a regression verifier.
    expected_method_counts = {
        "subscribe": 1,
        "check_upgrade": 1,
        "start_upload": 1,
        "upload_chunk": 650,
        "end_upload": 1,
        "start_install": 1,
    }
    if dict(method_counts) != expected_method_counts:
        raise ProtocolError(
            f"unexpected method sequence/counts: {dict(method_counts)}"
        )
    if full_chunk_counts != Counter({65536: 649, 62665: 1}):
        raise ProtocolError(f"unexpected upload chunk sizes: {dict(full_chunk_counts)}")

    # Ensure the exact order is the expected transactional sequence.
    method_sequence = [item["method"] for item in invocations]
    expected_sequence = (
        ["subscribe", "check_upgrade", "start_upload"]
        + ["upload_chunk"] * 650
        + ["end_upload", "start_install"]
    )
    if method_sequence != expected_sequence:
        raise ProtocolError("unexpected SoftwareUpdater invocation order")

    summary = {
        "input": {
            "path": str(path),
            "size": len(stream),
            "sha256": stream_sha,
        },
        "salutation_hex": SALUTATION.hex(),
        "salutation_ascii": "DORIC\\n\\x1b",
        "frame_count": len(frames),
        "all_frames_end_at_eof": frames[-1].end_offset == len(stream),
        "negotiation": negotiation,
        "numeric_service_mapping_for_this_session": {
            "receive_type_0": "SoftwareUpdater",
            "receive_type_1": "HalleyController",
            "transmit_type_0": "HalleyObserver",
            "transmit_type_1": "SoftwareUpdateObserver",
        },
        "method_counts": dict(method_counts),
        "first_invocations": [
            {key: value for key, value in item.items() if key != "chunk"}
            for item in invocations[:4]
        ],
        "last_invocations": [
            {key: value for key, value in item.items() if key != "chunk"}
            for item in invocations[-3:]
        ],
        "upload": {
            "upload_id": start_upload["upload_id"],
            "path": start_upload["path"],
            "declared_size": expected_size,
            "reassembled_size": len(reconstructed),
            "reassembled_sha256": reconstructed_sha,
            "chunk_count": len(chunks),
            "chunk_sizes": dict(sorted(full_chunk_counts.items())),
            "end_upload_version": end_upload["version"],
            "start_install_version": start_install["version_or_identifier"],
        },
        "sample_frames": {
            "get_status": build_halley_command(20).hex(" "),
            "get_position": build_halley_command(21).hex(" "),
            "get_capabilities": build_halley_command(22).hex(" "),
            "ramp_left_speed_5": build_halley_command(23, encode_svar(5)).hex(" "),
            "ramp_pt_stop": build_halley_command(31).hex(" "),
            "ramp_zoom_in_speed_5": build_halley_command(33, encode_svar(5)).hex(" "),
            "ramp_zoom_stop": build_halley_command(35).hex(" "),
            "focus_near_speed_5": build_halley_command(37, encode_svar(5)).hex(" "),
            "focus_stop": build_halley_command(39).hex(" "),
            "autofocus_trigger": build_halley_command(41).hex(" "),
            "power_on": build_halley_command(43).hex(" "),
            "power_off": build_halley_command(44).hex(" "),
            "position_set_example": build_halley_command(
                19,
                encode_camera_position_set(
                    pan=(1000, True),
                    tilt=(-500, True),
                    zoom=(5000, True),
                    focus=(0, False),
                ),
            ).hex(" "),
        },
    }
    return summary


def format_text(summary: dict[str, Any]) -> str:
    upload = summary["upload"]
    lines = [
        "Cisco Precision 60 DORIC capture verification",
        "=" * 48,
        f"Input: {summary['input']['path']}",
        f"Input size: {summary['input']['size']:,} bytes",
        f"Input SHA-256: {summary['input']['sha256']}",
        f"Salutation: {summary['salutation_ascii']} ({summary['salutation_hex']})",
        f"Parsed frames: {summary['frame_count']}",
        f"Frames terminate exactly at EOF: {summary['all_frames_end_at_eof']}",
        "",
        "Negotiated receive types:",
    ]
    for index, item in enumerate(summary["negotiation"]["receive_types_in_wire_order"]):
        lines.append(f"  [{index}] {item['name']}: {item['sha256_like_id']}")
    lines.append("Negotiated transmit types:")
    for index, item in enumerate(summary["negotiation"]["transmit_types_in_wire_order"]):
        lines.append(f"  [{index}] {item['name']}: {item['sha256_like_id']}")

    lines.extend(
        [
            "",
            f"Method counts: {summary['method_counts']}",
            "",
            "Upload:",
            f"  ID: {upload['upload_id']}",
            f"  Target path: {upload['path']}",
            f"  Declared/reassembled size: {upload['declared_size']:,} bytes",
            f"  Reassembled SHA-256: {upload['reassembled_sha256']}",
            f"  Chunks: {upload['chunk_count']} {upload['chunk_sizes']}",
            f"  end_upload version: {upload['end_upload_version']}",
            f"  start_install version: {upload['start_install_version']}",
            "",
            "Sample HalleyController frames:",
        ]
    )
    for name, frame_hex in summary["sample_frames"].items():
        lines.append(f"  {name}: {frame_hex}")
    lines.append("")
    lines.append("Verification result: PASS")
    return "\n".join(lines) + "\n"


def self_test() -> None:
    signed_values = [
        0,
        1,
        -1,
        63,
        -63,
        64,
        -64,
        127,
        -127,
        128,
        -128,
        1000,
        -500,
        5000,
        42_595_529,
        -2_147_483_647,
        2_147_483_647,
    ]
    for value in signed_values:
        encoded = encode_svar(value)
        decoded, end = decode_svar(encoded)
        assert end == len(encoded) and decoded == value, (value, encoded.hex(), decoded)

    unsigned_values = [0, 1, 127, 128, 134, 16_383, 16_384, 65_536, 65_543, 2**32 - 1]
    for value in unsigned_values:
        encoded = encode_uvar(value)
        decoded, end = decode_uvar(encoded)
        assert end == len(encoded) and decoded == value, (value, encoded.hex(), decoded)

    assert encode_uvar(134) == bytes.fromhex("8106")
    assert encode_uvar(65543) == bytes.fromhex("848007")
    assert encode_svar(1000) == bytes.fromhex("8768")
    assert encode_svar(-500) == bytes.fromhex("c374")
    assert encode_svar(5000) == bytes.fromhex("a708")
    assert encode_svar(42_595_529) == bytes.fromhex("94a7e949")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "capture",
        nargs="?",
        type=Path,
        default=Path("doric_session.bin"),
        help="decrypted DORIC stream (default: doric_session.bin)",
    )
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    parser.add_argument(
        "--write-upload",
        type=Path,
        help="write the verified reassembled upload to this path",
    )
    args = parser.parse_args()

    try:
        self_test()
        summary = verify_capture(args.capture, args.write_upload)
    except (OSError, ProtocolError, ValueError, AssertionError) as exc:
        print(f"verification failed: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(format_text(summary), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
