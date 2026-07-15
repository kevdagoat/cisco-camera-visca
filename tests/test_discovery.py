from __future__ import annotations

import io
import json
import struct
import unittest
from contextlib import redirect_stdout
from typing import Any, cast
from unittest.mock import Mock, patch

from cisco_camera_visca.cli import main as cli_main
from cisco_camera_visca.discovery import (
    NOD_INDICATION_OPCODE,
    NOD_MAGIC,
    DiscoveredDevice,
    NetworkInterface,
    NodProtocolError,
    SocketFactory,
    _is_doric_available,
    decode_nod_indication,
    resolve_interfaces,
)
from cisco_camera_visca.doric import DORIC_PORT


def _attribute(attribute_type: int, value: bytes) -> bytes:
    padding = b"\x00" * (-len(value) % 4)
    return struct.pack(">HH", attribute_type, len(value)) + value + padding


class NodProtocolTests(unittest.TestCase):
    def test_decodes_firmware_indication_tlvs(self) -> None:
        packet = (
            NOD_MAGIC
            + bytes((NOD_INDICATION_OPCODE,))
            + _attribute(0x0010, b"halley-camera")
            + _attribute(0x0011, (7).to_bytes(4, "big"))
        )

        self.assertEqual(decode_nod_indication(packet), ("halley-camera", 7))

    def test_ignores_unknown_attributes(self) -> None:
        packet = (
            NOD_MAGIC
            + b"\x02"
            + _attribute(0x0001, b"extra")
            + _attribute(0x0010, b"camera")
            + _attribute(0x0011, bytes.fromhex("01 02 03 04"))
        )
        self.assertEqual(decode_nod_indication(packet), ("camera", 0x01020304))

    def test_rejects_truncated_attribute(self) -> None:
        packet = NOD_MAGIC + b"\x02" + struct.pack(">HH", 0x10, 8) + b"short"
        with self.assertRaisesRegex(NodProtocolError, "truncated"):
            decode_nod_indication(packet)

    def test_rejects_non_indication(self) -> None:
        with self.assertRaisesRegex(NodProtocolError, "not a NOD indication"):
            decode_nod_indication(NOD_MAGIC + b"\x01")


class InterfaceTests(unittest.TestCase):
    @patch("cisco_camera_visca.discovery.socket.if_nameindex")
    def test_resolves_names_indices_and_deduplicates(self, interfaces: Mock) -> None:
        interfaces.return_value = [(3, "Ethernet"), (8, "Wi-Fi")]
        self.assertEqual(
            resolve_interfaces(("Ethernet", "8", "Ethernet")),
            (
                NetworkInterface(3, "Ethernet"),
                NetworkInterface(8, "Wi-Fi"),
            ),
        )

    @patch("cisco_camera_visca.discovery.socket.if_nameindex")
    def test_unknown_interface_fails(self, interfaces: Mock) -> None:
        interfaces.return_value = [(3, "Ethernet")]
        with self.assertRaisesRegex(RuntimeError, "unknown network interface"):
            resolve_interfaces(("missing",))


class DoricVerificationTests(unittest.TestCase):
    def test_connects_to_scoped_doric_endpoint(self) -> None:
        candidate = Mock()
        factory = Mock(return_value=candidate)

        available = _is_doric_available(
            "fe80::1234",
            9,
            0.25,
            cast(SocketFactory, factory),
        )

        self.assertTrue(available)
        candidate.settimeout.assert_called_once_with(0.25)
        candidate.connect.assert_called_once_with(("fe80::1234", DORIC_PORT, 0, 9))
        candidate.close.assert_called_once()

    def test_failed_connection_is_not_available(self) -> None:
        candidate = Mock()
        candidate.connect.side_effect = OSError("refused")
        factory = Mock(return_value=candidate)

        self.assertFalse(
            _is_doric_available(
                "fe80::1234",
                9,
                0.25,
                cast(SocketFactory, factory),
            )
        )
        candidate.close.assert_called_once()


class DiscoverCLITests(unittest.TestCase):
    @patch("cisco_camera_visca.cli.discover_devices")
    def test_discover_table_output_and_options(self, discover: Mock) -> None:
        discover.return_value = (
            DiscoveredDevice(
                address="fe80::1234",
                interface="Ethernet",
                scope_id=3,
                node_name="Precision 60",
                device_type=7,
                doric_available=True,
            ),
        )
        output = io.StringIO()

        with redirect_stdout(output):
            result = cli_main(
                [
                    "discover",
                    "--interface",
                    "Ethernet",
                    "--timeout",
                    "1.5",
                    "--connect-timeout",
                    "0.4",
                ]
            )

        self.assertEqual(result, 0)
        discover.assert_called_once_with(
            timeout=1.5,
            interfaces=("Ethernet",),
            verify_doric=True,
            connect_timeout=0.4,
        )
        rendered = output.getvalue()
        self.assertIn("fe80::1234%Ethernet", rendered)
        self.assertIn("Precision 60", rendered)
        self.assertIn("yes", rendered)

    @patch("cisco_camera_visca.cli.discover_devices")
    def test_discover_json_preserves_unknown_verification(self, discover: Mock) -> None:
        discover.return_value = (
            DiscoveredDevice(
                address="fe80::abcd",
                interface="eth0",
                scope_id=2,
                node_name="camera",
                device_type=4,
                doric_available=None,
            ),
        )
        output = io.StringIO()

        with redirect_stdout(output):
            result = cli_main(["discover", "--json", "--no-verify-doric"])

        self.assertEqual(result, 0)
        payload = cast(list[dict[str, Any]], json.loads(output.getvalue()))
        self.assertEqual(payload[0]["scoped_address"], "fe80::abcd%eth0")
        self.assertIsNone(payload[0]["doric_available"])
        discover.assert_called_once_with(
            timeout=2.0,
            interfaces=(),
            verify_doric=False,
            connect_timeout=0.25,
        )


if __name__ == "__main__":
    unittest.main()
