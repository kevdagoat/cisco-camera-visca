from __future__ import annotations

import socket
import threading
import unittest
from unittest.mock import Mock, call, create_autospec, patch

from cisco_camera_visca.cli import main as cli_main
from cisco_camera_visca.doric import (
    CameraCapabilities,
    CameraPosition,
    CameraStatus,
    DoricCamera,
)
from cisco_camera_visca.visca import (
    ACK,
    COMPLETION,
    SYNTAX_ERROR,
    ViscaDispatcher,
    ViscaPacket,
    ViscaStreamDecoder,
    ViscaTCPServer,
    encode_packet_reply,
)


class ViscaStreamDecoderTests(unittest.TestCase):
    def test_raw_decoder_handles_split_and_joined_frames(self) -> None:
        decoder = ViscaStreamDecoder("raw")

        self.assertEqual(decoder.feed(bytes.fromhex("81 01 06")), [])
        packets = decoder.feed(bytes.fromhex("01 01 01 03 03 FF 81 09 04 00 FF"))

        self.assertEqual(
            [packet.payload for packet in packets],
            [
                bytes.fromhex("81 01 06 01 01 01 03 03 FF"),
                bytes.fromhex("81 09 04 00 FF"),
            ],
        )

    def test_auto_decoder_detects_visca_ip_and_preserves_sequence(self) -> None:
        payload = bytes.fromhex("81 09 04 00 FF")
        frame = bytes.fromhex("01 10 00 05 00 00 00 2A") + payload
        decoder = ViscaStreamDecoder("auto")

        packets = decoder.feed(frame)

        self.assertEqual(packets, [ViscaPacket(payload, 42, 0x0110)])
        reply = encode_packet_reply(packets[0], bytes.fromhex("90 50 02 FF"))
        self.assertEqual(
            reply,
            bytes.fromhex("01 11 00 04 00 00 00 2A 90 50 02 FF"),
        )

    def test_control_reset_uses_control_reply_header(self) -> None:
        packet = ViscaPacket(b"\x01", 7, 0x0200)
        self.assertEqual(
            encode_packet_reply(packet, b"\x01"),
            bytes.fromhex("02 01 00 01 00 00 00 07 01"),
        )

    def test_decoder_rejects_oversized_raw_frame(self) -> None:
        decoder = ViscaStreamDecoder("raw")
        with self.assertRaisesRegex(ValueError, "exceeds maximum size"):
            decoder.feed(b"\x81" + b"\x00" * 1023 + b"\xff")


class ViscaDispatcherTests(unittest.TestCase):
    def setUp(self) -> None:
        self.camera = create_autospec(DoricCamera, instance=True)
        self.capabilities = CameraCapabilities(
            camera_id=1,
            serial_number="test",
            software_id="test",
            pan_min=-10_000,
            pan_max=10_000,
            tilt_min=-5_000,
            tilt_max=5_000,
            zoom_min=0,
            zoom_max=8_000,
            focus_min=0,
            focus_max=10_000,
        )
        self.position = CameraPosition(pan=0, tilt=0, zoom=8_000, focus=5_000)
        self.status = CameraStatus(
            flipped=False,
            mirrored=False,
            focus_mode=3,
            powered=True,
            upside_down=False,
        )
        self.camera.configure_mock(
            connected=True,
            latest_capabilities=self.capabilities,
            latest_position=self.position,
            latest_status=self.status,
        )
        self.dispatcher = ViscaDispatcher(self.camera, max_speed=8)

    def test_pan_tilt_drive_returns_ack_completion_and_scales_speed(self) -> None:
        responses = self.dispatcher.handle(
            ViscaPacket(bytes.fromhex("81 01 06 01 18 14 01 01 FF"))
        )

        self.assertEqual(responses, [ACK, COMPLETION])
        self.camera.move_up_left.assert_called_once_with(8, 8)

    def test_stop_drive_stops_pan_tilt(self) -> None:
        self.dispatcher.handle(
            ViscaPacket(bytes.fromhex("81 01 06 01 01 01 03 03 FF"))
        )
        self.camera.stop_pan_tilt.assert_called_once()

    def test_variable_zoom_and_focus_translate(self) -> None:
        self.dispatcher.handle(ViscaPacket(bytes.fromhex("81 01 04 07 27 FF")))
        self.dispatcher.handle(ViscaPacket(bytes.fromhex("81 01 04 08 30 FF")))

        self.camera.zoom_in.assert_called_once_with(8)
        self.camera.focus_near.assert_called_once_with(1)

    def test_position_and_power_inquiries(self) -> None:
        position = self.dispatcher.handle(
            ViscaPacket(bytes.fromhex("81 09 06 12 FF"))
        )
        power = self.dispatcher.handle(ViscaPacket(bytes.fromhex("81 09 04 00 FF")))

        self.assertEqual(position, [bytes.fromhex("90 50 00 00 00 00 00 00 00 00 FF")])
        self.assertEqual(power, [bytes.fromhex("90 50 02 FF")])

    def test_absolute_position_maps_classic_visca_ranges_to_capabilities(self) -> None:
        self.dispatcher.handle(
            ViscaPacket(
                bytes.fromhex(
                    "81 01 06 02 18 14 00 09 09 00 00 05 01 00 FF"
                )
            )
        )

        self.camera.set_position.assert_called_once_with(pan=10_000, tilt=5_000)

    def test_direct_zoom_reverses_wide_to_tele_native_axis(self) -> None:
        self.dispatcher.handle(
            ViscaPacket(bytes.fromhex("81 01 04 47 00 00 00 00 FF"))
        )
        self.dispatcher.handle(
            ViscaPacket(bytes.fromhex("81 01 04 47 04 00 00 00 FF"))
        )

        self.assertEqual(
            self.camera.set_position.call_args_list,
            [
                call(zoom=8_000),
                call(zoom=0),
            ],
        )

    def test_in_memory_preset_set_and_recall(self) -> None:
        self.dispatcher.handle(ViscaPacket(bytes.fromhex("81 01 04 3F 01 05 FF")))
        self.dispatcher.handle(ViscaPacket(bytes.fromhex("81 01 04 3F 02 05 FF")))

        self.camera.set_position.assert_called_once_with(
            pan=0,
            tilt=0,
            zoom=8_000,
            focus=5_000,
        )

    def test_unsupported_command_returns_syntax_error(self) -> None:
        self.assertEqual(
            self.dispatcher.handle(ViscaPacket(bytes.fromhex("81 01 04 7F 00 FF"))),
            [SYNTAX_ERROR],
        )


class ViscaTCPServerTests(unittest.TestCase):
    def test_raw_tcp_client_can_drive_camera(self) -> None:
        camera = create_autospec(DoricCamera, instance=True)
        camera.configure_mock(connected=True)
        dispatcher = ViscaDispatcher(camera)
        server = ViscaTCPServer(("127.0.0.1", 0), dispatcher, protocol_mode="raw")
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with socket.create_connection(
                ("127.0.0.1", server.server_address[1]),
                timeout=2,
            ) as client:
                client.sendall(bytes.fromhex("81 01 06 01 01 01 01 03 FF"))
                response = bytearray()
                while len(response) < len(ACK) + len(COMPLETION):
                    response.extend(client.recv(64))
            self.assertEqual(bytes(response), ACK + COMPLETION)
            camera.pan_left.assert_called_once_with(1)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


class UnifiedCLITests(unittest.TestCase):
    @patch("cisco_camera_visca.cli.run_visca_bridge")
    def test_bridge_subcommand_passes_tcp_options(self, run_bridge: Mock) -> None:
        result = cli_main(
            [
                "bridge",
                "192.0.2.20",
                "--host",
                "127.0.0.1",
                "--port",
                "6000",
                "--protocol",
                "raw",
                "--max-speed",
                "6",
                "--position-digits",
                "5",
            ]
        )

        self.assertEqual(result, 0)
        run_bridge.assert_called_once_with(
            "192.0.2.20",
            host="127.0.0.1",
            port=6000,
            protocol_mode="raw",
            max_speed=6,
            position_digits=5,
            connect_timeout=10.0,
            state_timeout=2.0,
            stop_on_disconnect=True,
        )


if __name__ == "__main__":
    unittest.main()
