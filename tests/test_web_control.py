import json
import threading
import time
import unittest
import urllib.error
import urllib.request
from typing import cast
from unittest.mock import create_autospec

from cisco_camera_visca.doric import (
    DoricCallback,
    DoricCamera,
    FaceDetection,
    HalleyObserverMethod,
)
from examples.web_control import (
    CameraControlService,
    CameraHTTPServer,
    FaceAutoTracker,
    HistoricalFaceMap,
    TrackingConfig,
)


class CameraControlServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self._mock = create_autospec(DoricCamera, instance=True)
        self._mock.configure_mock(
            connected=True,
            address="192.0.2.10",
            latest_status=None,
            latest_position=None,
            latest_capabilities=None,
            last_error=None,
        )
        self._camera = cast(DoricCamera, self._mock)
        self._service = CameraControlService(self._camera)

    def tearDown(self) -> None:
        self._service.close()

    def test_dispatches_movement_and_position(self) -> None:
        self._service.execute({"command": "move", "direction": "up_left", "speed": 6})
        self._service.execute(
            {"command": "position", "pan": 1000, "tilt": -500, "zoom": 5000}
        )

        self._mock.move_up_left.assert_called_once_with(6, 6)
        self._mock.set_position.assert_called_once_with(
            pan=1000,
            tilt=-500,
            zoom=5000,
            focus=None,
        )

    def test_face_callback_can_be_drawn(self) -> None:
        callback_handler = self._mock.add_callback_handler.call_args.args[0]
        faces = (FaceDetection(10, 20, 30, 40, 90),)
        callback_handler(
            DoricCallback(
                method=HalleyObserverMethod.FACES,
                payload=faces,
                object_id=1,
            )
        )

        state = self._service.execute({"command": "draw_faces"})

        self._mock.draw_detected_faces.assert_called_once_with(faces)
        self.assertEqual(state["faces"], [[10, 20, 30, 40, 90]])

    def test_rejects_unknown_command(self) -> None:
        with self.assertRaisesRegex(ValueError, "unsupported command"):
            self._service.execute({"command": "factory_reset"})

    def test_toggles_auto_tracking_and_device_overlay(self) -> None:
        tracking_state = self._service.execute(
            {"command": "auto_tracking", "enabled": True}
        )
        overlay_state = self._service.execute(
            {"command": "face_overlay", "enabled": True}
        )

        self.assertTrue(tracking_state["auto_tracking"])
        self.assertTrue(overlay_state["face_overlay"])
        self.assertEqual(self._mock.start_face_detection.call_count, 2)


class FaceAutoTrackerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._mock = create_autospec(DoricCamera, instance=True)
        self._mock.configure_mock(
            connected=True,
            latest_position=None,
            latest_capabilities=None,
        )
        self._tracker = FaceAutoTracker(
            cast(DoricCamera, self._mock),
            TrackingConfig(),
            sleeper=lambda _seconds: None,
        )

    def tearDown(self) -> None:
        self._tracker.close()

    def test_selects_largest_credible_face(self) -> None:
        selected = self._tracker.select_target(
            (
                FaceDetection(982, 508, 20, 3, 1),
                FaceDetection(100, 200, 80, 1, 1),
                FaceDetection(300, 400, 140, 2, 1),
            )
        )

        self.assertEqual(selected, FaceDetection(300, 400, 140, 2, 1))

    def test_tracks_left_up_but_zoom_gate_blocks_edge_face(self) -> None:
        self._tracker._track_face(FaceDetection(100, 100, 100, 1, 1))

        self._mock.move_up_left.assert_called_once()
        self._mock.zoom_in.assert_not_called()
        self._mock.stop_pan_tilt.assert_called_once()
        self._mock.stop_zoom.assert_not_called()

    def test_tracks_right_down_but_zoom_gate_blocks_edge_face(self) -> None:
        self._tracker._track_face(FaceDetection(1500, 750, 300, 1, 1))

        self._mock.move_down_right.assert_called_once()
        self._mock.zoom_out.assert_not_called()
        self._mock.stop_pan_tilt.assert_called_once()
        self._mock.stop_zoom.assert_not_called()

    def test_three_of_four_consistent_small_faces_zoom_in(self) -> None:
        now = time.monotonic()
        sizes = (100, 102, 104, 120)
        target = None
        for frame, size in enumerate(sizes, start=1):
            face = FaceDetection(
                (1920 - size) // 2,
                (1080 - size) // 2,
                size,
                1,
                frame,
            )
            target, _matched = self._tracker._history.update(
                (face,),
                now + frame * 0.1,
            )
        self.assertIsNotNone(target)
        if target is None:
            self.fail("filtered target unexpectedly missing")

        self._tracker._track_face(target)

        self._mock.zoom_in.assert_called_once()
        self._mock.stop_zoom.assert_called_once()
        self._mock.pan_left.assert_not_called()
        self.assertEqual(self._tracker._history.zoom_confirmation_count, 0)

    def test_three_of_four_consistent_large_faces_zoom_out(self) -> None:
        now = time.monotonic()
        sizes = (300, 306, 294, 350)
        target = None
        for frame, size in enumerate(sizes, start=1):
            face = FaceDetection(
                (1920 - size) // 2,
                (1080 - size) // 2,
                size,
                1,
                frame,
            )
            target, _matched = self._tracker._history.update(
                (face,),
                now + frame * 0.1,
            )
        self.assertIsNotNone(target)
        if target is None:
            self.fail("filtered target unexpectedly missing")

        self._tracker._track_face(target)

        self._mock.zoom_out.assert_called_once()
        self._mock.stop_zoom.assert_called_once()
        self._mock.pan_right.assert_not_called()
        self.assertEqual(self._tracker._history.zoom_confirmation_count, 0)

    def test_zoom_waits_for_full_four_sample_window(self) -> None:
        now = time.monotonic()
        target = None
        for frame, size in enumerate((100, 101, 102), start=1):
            face = FaceDetection(
                (1920 - size) // 2,
                (1080 - size) // 2,
                size,
                1,
                frame,
            )
            target, _matched = self._tracker._history.update(
                (face,),
                now + frame * 0.1,
            )
        self.assertIsNotNone(target)
        if target is None:
            self.fail("filtered target unexpectedly missing")

        self._tracker._track_face(target)

        self._mock.zoom_in.assert_not_called()
        self._mock.zoom_out.assert_not_called()

    def test_history_averages_rejects_outlier_and_translates_motion(self) -> None:
        history = HistoricalFaceMap(TrackingConfig())
        first, first_matched = history.update((FaceDetection(100, 200, 100, 1, 1),), 1.0)
        averaged, second_matched = history.update(
            (FaceDetection(120, 220, 100, 1, 2),),
            2.0,
        )
        rejected, outlier_matched = history.update(
            (FaceDetection(1500, 800, 100, 1, 3),),
            3.0,
        )

        self.assertTrue(first_matched)
        self.assertTrue(second_matched)
        self.assertFalse(outlier_matched)
        self.assertIsNotNone(first)
        self.assertIsNotNone(averaged)
        self.assertIsNotNone(rejected)
        if averaged is None or rejected is None:
            self.fail("historical target unexpectedly missing")
        self.assertGreater(averaged.field0, first.field0 if first is not None else 0)
        self.assertLess(averaged.field0, 120)
        self.assertLess(abs(rejected.field0 - averaged.field0), 5)

        history.translate_camera_motion(offset_x=100)
        translated = history.snapshot(3.1)
        self.assertIsNotNone(translated)
        if translated is None:
            self.fail("translated target unexpectedly missing")
        self.assertAlmostEqual(translated.field0 - rejected.field0, 100, delta=3)

        history.translate_camera_motion(scale=1.2)
        scaled = history.snapshot(3.2)
        self.assertIsNotNone(scaled)
        if scaled is None:
            self.fail("scaled target unexpectedly missing")
        self.assertEqual(scaled.field2, 120)

    def test_history_interpolates_between_detector_callbacks(self) -> None:
        history = HistoricalFaceMap(TrackingConfig())
        history.update((FaceDetection(100, 200, 100, 1, 1),), 1.0)
        current, matched = history.update(
            (FaceDetection(200, 200, 100, 1, 2),),
            2.0,
        )
        predicted = history.snapshot(2.5)

        self.assertTrue(matched)
        self.assertIsNotNone(current)
        self.assertIsNotNone(predicted)
        if current is None or predicted is None:
            self.fail("interpolated target unexpectedly missing")
        self.assertGreater(predicted.field0, current.field0)
        self.assertLess(predicted.field0, 200)

    def test_no_face_search_slowly_zooms_out(self) -> None:
        changed = self._tracker._search_zoom_out(time.monotonic())

        self.assertTrue(changed)
        self._mock.zoom_out.assert_called_once_with(2)
        self._mock.stop_zoom.assert_called_once()

    def test_commanded_camera_motion_translates_historical_box(self) -> None:
        now = time.monotonic()
        face = FaceDetection(100, 100, 100, 1, 1)
        self._tracker._history.update((face,), now)
        before = self._tracker._history.snapshot(now)

        self._tracker._track_face(face)
        after = self._tracker._history.snapshot(now)

        self.assertIsNotNone(before)
        self.assertIsNotNone(after)
        if before is None or after is None:
            self.fail("historical target unexpectedly missing")
        self.assertGreater(after.field0, before.field0)
        self.assertGreater(after.field1, before.field1)

    def test_centered_target_inside_deadbands_does_not_move(self) -> None:
        self._tracker._track_face(FaceDetection(870, 450, 180, 1, 1))

        self._mock.move_up_left.assert_not_called()
        self._mock.move_down_right.assert_not_called()
        self._mock.zoom_in.assert_not_called()
        self._mock.zoom_out.assert_not_called()

    def test_overlay_worker_draws_latest_boxes(self) -> None:
        faces = (FaceDetection(100, 200, 80, 1, 1),)
        self._tracker.set_overlay(True)
        self._tracker.update_faces(faces)
        deadline = time.monotonic() + 1
        while not self._mock.draw_detected_faces.called and time.monotonic() < deadline:
            time.sleep(0.01)

        self._mock.draw_detected_faces.assert_called_with(faces)


class CameraHTTPServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._mock = create_autospec(DoricCamera, instance=True)
        self._mock.configure_mock(
            connected=True,
            address="192.0.2.10",
            latest_status=None,
            latest_position=None,
            latest_capabilities=None,
            last_error=None,
        )
        self._service = CameraControlService(cast(DoricCamera, self._mock))
        self._server = CameraHTTPServer(
            ("127.0.0.1", 0),
            self._service,
            b"<html>control-token</html>",
            "test-token",
        )
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        self._base_url = f"http://127.0.0.1:{self._server.server_address[1]}"

    def tearDown(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)
        self._service.close()

    def test_serves_page_and_state(self) -> None:
        with urllib.request.urlopen(f"{self._base_url}/", timeout=2) as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(response.read(), b"<html>control-token</html>")
        with urllib.request.urlopen(f"{self._base_url}/api/state", timeout=2) as response:
            state = json.loads(response.read())
            self.assertTrue(state["connected"])
            self.assertEqual(state["address"], "192.0.2.10")

    def test_command_requires_token(self) -> None:
        request = urllib.request.Request(
            f"{self._base_url}/api/command",
            data=b'{"command":"refresh"}',
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(request, timeout=2)
        self.assertEqual(caught.exception.code, 403)

    def test_valid_command_reaches_camera(self) -> None:
        request = urllib.request.Request(
            f"{self._base_url}/api/command",
            data=b'{"command":"move","direction":"left","speed":5}',
            headers={
                "Content-Type": "application/json",
                "X-Control-Token": "test-token",
            },
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=2) as response:
            self.assertEqual(response.status, 200)
        self._mock.pan_left.assert_called_once_with(5)


if __name__ == "__main__":
    unittest.main()
