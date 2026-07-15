import unittest
from pathlib import Path

from cisco_camera_visca.doric.binary import (
    BOOL,
    BYTE,
    FLOAT32,
    STRING,
    SVAR,
    UVAR,
    DecodeCursor,
    DoricProtocolError,
    decode_as,
)
from cisco_camera_visca.doric.models import (
    CAMERA_POSITION_SET_CODEC,
    CallLedState,
    CameraConfig,
    CameraPositionSet,
    CameraStatus,
    DoricCallback,
    HalleyObserverMethod,
    Invocation,
)
from cisco_camera_visca.doric.protocol import (
    DEFAULT_INTRODUCTION,
    DoricCameraProtocol,
    DoricFrameDecoder,
    decode_frame,
    decode_introduction,
    decode_invocation,
    encode_frame,
    encode_invocation,
)


class DoricBinaryCodecTests(unittest.TestCase):
    def test_unsigned_varint_fixtures(self) -> None:
        fixtures = {
            0: "00",
            127: "7f",
            128: "8100",
            134: "8106",
            65_536: "848000",
            65_543: "848007",
        }
        for value, expected_hex in fixtures.items():
            with self.subTest(value=value):
                encoded = UVAR.encode(value)
                self.assertEqual(encoded.hex(), expected_hex)
                cursor = DecodeCursor(encoded)
                self.assertEqual(decode_as(UVAR, cursor, int), value)
                cursor.require_end()

    def test_signed_varint_fixtures(self) -> None:
        fixtures = {
            0: "00",
            63: "3f",
            -63: "7f",
            64: "8040",
            -64: "c040",
            1000: "8768",
            -500: "c374",
            5000: "a708",
            42_595_529: "94a7e949",
        }
        for value, expected_hex in fixtures.items():
            with self.subTest(value=value):
                encoded = SVAR.encode(value)
                self.assertEqual(encoded.hex(), expected_hex)
                cursor = DecodeCursor(encoded)
                self.assertEqual(decode_as(SVAR, cursor, int), value)
                cursor.require_end()

    def test_position_set_matches_firmware_fixture(self) -> None:
        position = CameraPositionSet.from_optional(pan=1000, tilt=-500, zoom=5000)
        self.assertEqual(
            CAMERA_POSITION_SET_CODEC.encode(position).hex(" "),
            "87 68 01 c3 74 01 a7 08 01 00 00",
        )


class DoricFramingTests(unittest.TestCase):
    def test_incremental_decoder_handles_split_and_joined_frames(self) -> None:
        decoder = DoricFrameDecoder()
        stream = encode_frame(b"first") + encode_frame(b"second")

        self.assertEqual(decoder.feed(stream[:2]), [])
        self.assertEqual(decoder.feed(stream[2:7]), [b"first"])
        self.assertEqual(decoder.feed(stream[7:]), [b"second"])

    def test_decoder_rejects_oversized_frame(self) -> None:
        decoder = DoricFrameDecoder(max_frame_size=3)
        with self.assertRaisesRegex(DoricProtocolError, "exceeds limit"):
            decoder.feed(encode_frame(b"four"))

    def test_default_introduction_matches_captured_stream(self) -> None:
        capture_path = Path("src/cisco_camera_visca/data/doric_session.bin")
        with capture_path.open("rb") as capture_file:
            capture = capture_file.read(143)
        protocol = DoricCameraProtocol()

        self.assertEqual(protocol.open_session(), capture)
        self.assertEqual(decode_introduction(capture), DEFAULT_INTRODUCTION)


class DoricCameraProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        self._protocol = DoricCameraProtocol()

    def test_known_controller_commands(self) -> None:
        self.assertEqual(self._protocol.get_status().hex(" "), "03 01 01 14")
        self.assertEqual(self._protocol.get_position().hex(" "), "03 01 01 15")
        self.assertEqual(self._protocol.get_capabilities().hex(" "), "03 01 01 16")
        self.assertEqual(self._protocol.ramp_left(5).hex(" "), "04 01 01 17 05")
        self.assertEqual(self._protocol.zoom_in(5).hex(" "), "04 01 01 21 05")
        self.assertEqual(self._protocol.focus_near(5).hex(" "), "04 01 01 25 05")
        self.assertEqual(self._protocol.power_on().hex(" "), "03 01 01 2b")

    def test_all_recovered_controller_methods_are_exposed(self) -> None:
        config = CameraConfig(
            brightness_auto=True,
            brightness_level=0,
            whitebalance_auto=True,
            whitebalance_level=0,
            focus_mode=1,
            backlight_on=False,
            exposure_compensation_level=0,
            mirror_mode=1,
            flip_mode=1,
            gamma_auto=True,
            gamma_level=0,
            ir_mode_on=False,
            power_line_frequency_mode=2,
            video_format=1,
        )
        commands = (
            self._protocol.initial_commands()[0],
            self._protocol.pan_tilt_optical_digital(1.0, 2.0, 3.0, 4.0),
            self._protocol.pan_tilt_optical_digital_step(
                pan_present=True,
                pan=1,
                tilt_present=True,
                tilt=2,
                optical_zoom_present=True,
                optical_zoom=3,
                digital_zoom_present=True,
                digital_zoom=4,
            ),
            self._protocol.set_focus_distance(1.5),
            self._protocol.hunter_crop(1, 2, 3, 4),
            self._protocol.enable_hunter_mode(),
            self._protocol.disable_hunter_mode(),
            self._protocol.show_osd_text("face", 1, 2, 3, 4),
            self._protocol.draw_osd_square(1, 2, 3, 4),
            self._protocol.clear_osd(),
            self._protocol.set_system_led(1),
            self._protocol.set_call_led(CallLedState.ON),
            self._protocol.convert_preset_position(1, 2, 3),
            self._protocol.enable_speakertrack(),
            self._protocol.disable_speakertrack(),
            self._protocol.start_face_detection(),
            self._protocol.reboot(),
            self._protocol.configure(config),
            self._protocol.set_position(CameraPositionSet.from_optional(pan=1)),
            self._protocol.get_status(),
            self._protocol.get_position(),
            self._protocol.get_capabilities(),
            self._protocol.ramp_left(1),
            self._protocol.ramp_right(1),
            self._protocol.ramp_up(1),
            self._protocol.ramp_down(1),
            self._protocol.ramp_up_left(1, 2),
            self._protocol.ramp_up_right(1, 2),
            self._protocol.ramp_down_left(1, 2),
            self._protocol.ramp_down_right(1, 2),
            self._protocol.ramp_pan_tilt_stop(),
            self._protocol.pan_tilt_reset(),
            self._protocol.zoom_in(1),
            self._protocol.zoom_out(1),
            self._protocol.zoom_stop(),
            self._protocol.zoom_reset(),
            self._protocol.focus_near(1),
            self._protocol.focus_far(1),
            self._protocol.focus_stop(),
            self._protocol.focus_reset(),
            self._protocol.trigger_autofocus(),
            self._protocol.set_focus_logging(1),
            self._protocol.power_on(),
            self._protocol.power_off(),
        )

        method_ids = [
            decode_invocation(decode_frame(command)).method_id for command in commands
        ]
        self.assertEqual(method_ids, list(range(1, 45)))

    def test_position_command_matches_firmware_fixture(self) -> None:
        frame = self._protocol.set_position(
            CameraPositionSet.from_optional(pan=1000, tilt=-500, zoom=5000)
        )
        self.assertEqual(
            frame.hex(" "),
            "0e 01 01 13 87 68 01 c3 74 01 a7 08 01 00 00",
        )

    def test_initial_commands_subscribe_and_query(self) -> None:
        self.assertEqual(
            tuple(frame.hex(" ") for frame in self._protocol.initial_commands()),
            (
                "04 01 01 01 01",
                "03 01 01 14",
                "03 01 01 15",
                "03 01 01 16",
            ),
        )

    def test_decodes_status_callback_from_partial_stream(self) -> None:
        callback_body = bytes.fromhex("00 01 09 00 01 03 01 00")
        framed = encode_frame(callback_body)

        self.assertEqual(self._protocol.feed_data(framed[:3]), [])
        messages = self._protocol.feed_data(framed[3:])

        self.assertEqual(
            messages,
            [
                DoricCallback(
                    method=HalleyObserverMethod.STATUS,
                    payload=CameraStatus(
                        flipped=False,
                        mirrored=True,
                        focus_mode=3,
                        powered=True,
                        upside_down=False,
                    ),
                    object_id=1,
                )
            ],
        )

    def test_all_recovered_observer_callbacks_decode(self) -> None:
        def callback(method: HalleyObserverMethod, parameters: bytes = b"") -> bytes:
            return encode_invocation(
                Invocation(
                    service_type_id=0,
                    object_id=1,
                    method_id=method,
                    parameters=parameters,
                )
            )

        four_floats = b"".join(FLOAT32.encode(value) for value in (1.0, 2.0, 3.0, 4.0))
        five_signed = b"".join(SVAR.encode(value) for value in (1, 2, 3, 4, 5))
        four_signed = b"".join(SVAR.encode(value) for value in (1, 2, 3, 4))
        capabilities = (
            SVAR.encode(1)
            + STRING.encode("serial")
            + STRING.encode("software")
            + b"".join(SVAR.encode(value) for value in range(8))
        )
        stream = b"".join(
            (
                callback(HalleyObserverMethod.CAMERA_PTZF, four_floats),
                callback(HalleyObserverMethod.CONVERTED_PRESET_POSITION, four_floats),
                callback(
                    HalleyObserverMethod.CAMERA_MALFUNCTION,
                    STRING.encode("fault") + SVAR.encode(5) + BOOL.encode(True),
                ),
                callback(HalleyObserverMethod.FACES, UVAR.encode(1) + five_signed),
                callback(HalleyObserverMethod.INVALID_GAIN),
                callback(
                    HalleyObserverMethod.MOTION_REPORT,
                    UVAR.encode(2) + BOOL.encode(True) + BOOL.encode(False),
                ),
                callback(HalleyObserverMethod.SOURCE_PHYSICAL_ADDRESS, four_signed),
                callback(HalleyObserverMethod.CONFIG_COMPLETE),
                callback(
                    HalleyObserverMethod.STATUS,
                    BOOL.encode(False)
                    + BOOL.encode(False)
                    + UVAR.encode(1)
                    + BOOL.encode(True)
                    + BOOL.encode(False),
                ),
                callback(HalleyObserverMethod.POSITION, four_signed),
                callback(HalleyObserverMethod.CAPABILITIES, capabilities),
                callback(HalleyObserverMethod.POWER_ON_COMPLETE),
                callback(HalleyObserverMethod.VIDEO_FORMAT, SVAR.encode(1)),
                callback(HalleyObserverMethod.INFRARED, BYTE.encode(0x42)),
            )
        )

        messages = self._protocol.feed_data(stream)

        self.assertEqual(
            [message.method for message in messages if isinstance(message, DoricCallback)],
            list(HalleyObserverMethod),
        )


if __name__ == "__main__":
    unittest.main()
