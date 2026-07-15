import ssl
import threading
import unittest

from cisco_camera_visca.doric import (
    DoricCamera,
    DoricConnectionError,
    FaceDetection,
    HalleyObserverMethod,
    Invocation,
    encode_invocation,
)
from cisco_camera_visca.doric.binary import SVAR, UVAR
from cisco_camera_visca.doric.models import CameraStatus
from cisco_camera_visca.doric.protocol import DoricCameraProtocol


class FakeDoricSocket:
    def __init__(self, receive_data: bytes) -> None:
        self._receive_data = bytearray(receive_data)
        self._closed = False
        self._condition = threading.Condition()
        self.sent: list[bytes] = []

    def sendall(self, data: bytes, flags: int = 0, /) -> None:
        del flags
        with self._condition:
            if self._closed:
                raise OSError("socket closed")
            self.sent.append(bytes(data))

    def recv(self, buflen: int = 1024, flags: int = 0, /) -> bytes:
        del flags
        with self._condition:
            while not self._receive_data and not self._closed:
                self._condition.wait(timeout=0.1)
            if self._closed:
                return b""
            result = bytes(self._receive_data[:buflen])
            del self._receive_data[:buflen]
            return result

    def settimeout(self, value: float | None, /) -> None:
        del value

    def shutdown(self, how: int, /) -> None:
        del how
        with self._condition:
            self._closed = True
            self._condition.notify_all()

    def close(self) -> None:
        with self._condition:
            self._closed = True
            self._condition.notify_all()

    def version(self) -> str | None:
        return "TLSv1.2"

    def inject(self, data: bytes) -> None:
        with self._condition:
            self._receive_data.extend(data)
            self._condition.notify_all()


class DoricCameraTransportTests(unittest.TestCase):
    def setUp(self) -> None:
        self._socket = FakeDoricSocket(DoricCameraProtocol().open_session())

        def connect(
            address: str,
            port: int,
            connect_timeout: float,
            io_timeout: float,
            context: ssl.SSLContext,
        ) -> FakeDoricSocket:
            self.assertEqual(address, "192.0.2.10")
            self.assertEqual(port, 13496)
            self.assertGreater(connect_timeout, 0)
            self.assertGreater(io_timeout, 0)
            self.assertIsInstance(context, ssl.SSLContext)
            return self._socket

        self._camera = DoricCamera("192.0.2.10", connection_factory=connect)

    def tearDown(self) -> None:
        self._camera.close()

    def test_connects_negotiates_and_sends_controls(self) -> None:
        self._camera.connect()

        self.assertTrue(self._camera.connected)
        self.assertEqual(self._socket.sent[0], DoricCameraProtocol().open_session())
        self.assertEqual(
            tuple(data.hex(" ") for data in self._socket.sent[1:5]),
            (
                "04 01 01 01 01",
                "03 01 01 14",
                "03 01 01 15",
                "03 01 01 16",
            ),
        )

        self._camera.set_position(pan=1000, tilt=-500, zoom=5000)
        self._camera.start_face_detection()
        self._camera.draw_detected_face(FaceDetection(10, 20, 30, 40, 90))

        self.assertEqual(
            tuple(data.hex(" ") for data in self._socket.sent[-3:]),
            (
                "0e 01 01 13 87 68 01 c3 74 01 a7 08 01 00 00",
                "03 01 01 10",
                "08 01 01 09 0a 14 1e 1e 01",
            ),
        )

    def test_decodes_callbacks_updates_state_and_invokes_handler(self) -> None:
        handled = threading.Event()
        received = []

        def handler(callback) -> None:
            received.append(callback)
            handled.set()

        self._camera.add_callback_handler(handler)
        self._camera.connect()
        callback = encode_invocation(
            Invocation(
                service_type_id=0,
                object_id=1,
                method_id=HalleyObserverMethod.STATUS,
                parameters=bytes.fromhex("00 01 03 01 00"),
            )
        )
        self._socket.inject(callback)

        event = self._camera.next_callback(timeout=1)
        self.assertTrue(handled.wait(timeout=1))
        self.assertEqual(event.method, HalleyObserverMethod.STATUS)
        self.assertEqual(
            event.payload,
            CameraStatus(
                flipped=False,
                mirrored=True,
                focus_mode=3,
                powered=True,
                upside_down=False,
            ),
        )
        self.assertEqual(self._camera.latest_status, event.payload)
        self.assertEqual(received, [event])

    def test_face_callback_can_be_drawn_as_osd_squares(self) -> None:
        self._camera.connect()
        face_parameters = (
            UVAR.encode(1)
            + b"".join(SVAR.encode(value) for value in (10, 20, 30, 40, 90))
        )
        self._socket.inject(
            encode_invocation(
                Invocation(
                    service_type_id=0,
                    object_id=1,
                    method_id=HalleyObserverMethod.FACES,
                    parameters=face_parameters,
                )
            )
        )

        event = self._camera.next_callback(timeout=1)
        self.assertEqual(event.method, HalleyObserverMethod.FACES)
        payload = event.payload
        self.assertIsInstance(payload, tuple)
        if not isinstance(payload, tuple):
            self.fail("face callback payload is not a tuple")
        faces = tuple(item for item in payload if isinstance(item, FaceDetection))
        self._camera.draw_detected_faces(faces)

        self.assertEqual(self._socket.sent[-2].hex(" "), "03 01 01 0a")
        self.assertEqual(self._socket.sent[-1].hex(" "), "08 01 01 09 0a 14 1e 1e 01")

    def test_commands_fail_when_disconnected(self) -> None:
        with self.assertRaisesRegex(DoricConnectionError, "not connected"):
            self._camera.pan_left(5)

    def test_close_is_idempotent(self) -> None:
        self._camera.connect()
        self._camera.close()
        self._camera.close()

        self.assertFalse(self._camera.connected)
        self.assertIsNone(self._camera.last_error)


if __name__ == "__main__":
    unittest.main()
