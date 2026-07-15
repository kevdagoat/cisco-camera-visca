#!/usr/bin/env python3
"""Dependency-free local web controller for a provisioned Cisco DORIC camera."""

import argparse
import hmac
import json
import logging
import math
import secrets
import sys
import threading
import time
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import cast
from urllib.parse import urlsplit

from cisco_camera_visca.doric import (
    DoricCallback,
    DoricCamera,
    DoricCameraError,
    FaceDetection,
    HalleyObserverMethod,
)

MAX_REQUEST_SIZE = 16 * 1024
WEB_PAGE = Path(__file__).with_name("web_control.html")


@dataclass(frozen=True, slots=True)
class TrackingConfig:
    frame_width: int = 1920
    frame_height: int = 1080
    horizontal_deadband: int = 160
    vertical_deadband: int = 110
    target_face_size: int = 180
    zoom_deadband: int = 35
    zoom_gate_horizontal: int = 360
    zoom_gate_vertical: int = 260
    zoom_confirmation_window: int = 4
    zoom_confirmation_required: int = 3
    zoom_confirmation_tolerance: float = 0.05
    minimum_face_size: int = 45
    minimum_speed: int = 1
    maximum_speed: int = 4
    pulse_seconds: float = 0.45
    history_length: int = 6
    history_hold_seconds: float = 4.0
    association_radius: float = 480.0
    association_size_ratio: float = 2.8
    reacquire_after_misses: int = 3
    interpolation_alpha: float = 0.45
    velocity_alpha: float = 0.25
    prediction_seconds: float = 0.75
    maximum_position_velocity: float = 700.0
    maximum_size_velocity: float = 180.0
    translation_pixels_per_speed_second: float = 55.0
    zoom_scale_per_speed_second: float = 0.03
    no_face_zoom_delay: float = 3.0
    no_face_zoom_interval: float = 1.5
    search_zoom_speed: int = 2
    search_zoom_pulse_seconds: float = 0.12


@dataclass(frozen=True, slots=True)
class MappedFace:
    x: float
    y: float
    size: float
    marker: int
    frame: int
    observed_at: float

    @property
    def center(self) -> tuple[float, float]:
        return self.x + self.size / 2, self.y + self.size / 2

    @classmethod
    def from_detection(cls, face: FaceDetection, observed_at: float) -> "MappedFace":
        return cls(
            x=float(face.field0),
            y=float(face.field1),
            size=float(face.field2),
            marker=face.field3,
            frame=face.field4,
            observed_at=observed_at,
        )

    def to_detection(self, config: TrackingConfig) -> FaceDetection:
        size = max(1, round(self.size))
        x = max(0, min(config.frame_width - size, round(self.x)))
        y = max(0, min(config.frame_height - size, round(self.y)))
        return FaceDetection(x, y, size, self.marker, self.frame)

    def transformed(
        self,
        *,
        offset_x: float,
        offset_y: float,
        scale: float,
        config: TrackingConfig,
    ) -> "MappedFace":
        center_x, center_y = self.center
        frame_center_x = config.frame_width / 2
        frame_center_y = config.frame_height / 2
        new_size = max(1.0, self.size * scale)
        new_center_x = frame_center_x + (center_x - frame_center_x) * scale + offset_x
        new_center_y = frame_center_y + (center_y - frame_center_y) * scale + offset_y
        return MappedFace(
            x=new_center_x - new_size / 2,
            y=new_center_y - new_size / 2,
            size=new_size,
            marker=self.marker,
            frame=self.frame,
            observed_at=self.observed_at,
        )


class HistoricalFaceMap:
    """Robust motion-aware target history with smooth short-term prediction."""

    __slots__ = (
        "_config",
        "_estimate",
        "_history",
        "_last_frame",
        "_last_seen_at",
        "_misses",
        "_velocity",
        "_zoom_sizes",
    )

    def __init__(self, config: TrackingConfig) -> None:
        self._config = config
        self._history: deque[MappedFace] = deque(maxlen=config.history_length)
        self._estimate: MappedFace | None = None
        self._velocity = (0.0, 0.0, 0.0)
        self._zoom_sizes: deque[float] = deque(
            maxlen=config.zoom_confirmation_window
        )
        self._last_frame: int | None = None
        self._last_seen_at: float | None = None
        self._misses = 0

    @property
    def sample_count(self) -> int:
        return len(self._history)

    @property
    def zoom_confirmation_count(self) -> int:
        return len(self._zoom_sizes)

    def seconds_since_seen(self, now: float) -> float:
        if self._last_seen_at is None:
            return math.inf
        return max(0.0, now - self._last_seen_at)

    def update(
        self,
        faces: tuple[FaceDetection, ...],
        now: float,
    ) -> tuple[FaceDetection | None, bool]:
        candidates = tuple(
            face for face in faces if face.field2 >= self._config.minimum_face_size
        )
        frame = max((face.field4 for face in candidates), default=None)
        if frame is not None and frame == self._last_frame:
            return self.snapshot(now), False
        if frame is not None:
            self._last_frame = frame

        predicted = self.snapshot(now)
        current = (
            MappedFace.from_detection(predicted, now)
            if predicted is not None
            else None
        )
        if not candidates:
            self._misses += 1
            return self.snapshot(now), False

        selected = self._associate(current, candidates)
        if selected is None:
            self._misses += 1
            if current is not None and self._misses < self._config.reacquire_after_misses:
                return self.snapshot(now), False
            self._reset_target()
            selected = max(candidates, key=lambda face: face.field2)

        self._history.append(MappedFace.from_detection(selected, now))
        averaged = self._average()
        if averaged is not None:
            self._interpolate(averaged, now)
        self._zoom_sizes.append(float(selected.field2))
        self._last_seen_at = now
        self._misses = 0
        return self.snapshot(now), True

    def snapshot(self, now: float) -> FaceDetection | None:
        age = self.seconds_since_seen(now)
        if age > self._config.history_hold_seconds:
            self._reset_target()
            return None
        if self._estimate is None:
            return None
        lead = min(age, self._config.prediction_seconds)
        velocity_x, velocity_y, velocity_size = self._velocity
        predicted = MappedFace(
            x=self._estimate.x + velocity_x * lead,
            y=self._estimate.y + velocity_y * lead,
            size=max(1.0, self._estimate.size + velocity_size * lead),
            marker=self._estimate.marker,
            frame=self._estimate.frame,
            observed_at=self._estimate.observed_at,
        )
        return predicted.to_detection(self._config)

    def zoom_confirmed(self, zoom_error: int) -> bool:
        config = self._config
        if len(self._zoom_sizes) < config.zoom_confirmation_window:
            return False
        ordered = sorted(self._zoom_sizes)
        middle = len(ordered) // 2
        median = (
            ordered[middle]
            if len(ordered) % 2
            else (ordered[middle - 1] + ordered[middle]) / 2
        )
        tolerance = max(1.0, median * config.zoom_confirmation_tolerance)
        direction = -1 if zoom_error < 0 else 1
        confirmations = 0
        for size in self._zoom_sizes:
            size_error = size - config.target_face_size
            size_direction = -1 if size_error < -config.zoom_deadband else (
                1 if size_error > config.zoom_deadband else 0
            )
            if abs(size - median) <= tolerance and size_direction == direction:
                confirmations += 1
        return confirmations >= config.zoom_confirmation_required

    def consume_zoom_confirmation(self) -> None:
        self._zoom_sizes.clear()

    def translate_camera_motion(
        self,
        *,
        offset_x: float = 0.0,
        offset_y: float = 0.0,
        scale: float = 1.0,
    ) -> None:
        if self._history:
            self._history = deque(
                (
                    face.transformed(
                        offset_x=offset_x,
                        offset_y=offset_y,
                        scale=scale,
                        config=self._config,
                    )
                    for face in self._history
                ),
                maxlen=self._config.history_length,
            )
        if self._estimate is not None:
            self._estimate = self._estimate.transformed(
                offset_x=offset_x,
                offset_y=offset_y,
                scale=scale,
                config=self._config,
            )
        velocity_x, velocity_y, velocity_size = self._velocity
        self._velocity = (
            velocity_x * scale,
            velocity_y * scale,
            velocity_size * scale,
        )
        if scale != 1.0:
            self._zoom_sizes = deque(
                (size * scale for size in self._zoom_sizes),
                maxlen=self._config.zoom_confirmation_window,
            )

    def _associate(
        self,
        current: MappedFace | None,
        candidates: tuple[FaceDetection, ...],
    ) -> FaceDetection | None:
        if current is None:
            return max(candidates, key=lambda face: face.field2)
        current_x, current_y = current.center
        scored: list[tuple[float, FaceDetection]] = []
        for candidate in candidates:
            candidate_x = candidate.field0 + candidate.field2 / 2
            candidate_y = candidate.field1 + candidate.field2 / 2
            distance = math.hypot(candidate_x - current_x, candidate_y - current_y)
            size_ratio = max(candidate.field2, current.size) / max(
                min(candidate.field2, current.size),
                1,
            )
            radius = max(self._config.association_radius, current.size * 2.5)
            if distance <= radius and size_ratio <= self._config.association_size_ratio:
                scored.append((distance + abs(candidate.field2 - current.size), candidate))
        return min(scored, key=lambda item: item[0])[1] if scored else None

    def _average(self) -> MappedFace | None:
        if not self._history:
            return None
        weights = tuple((index + 1) ** 2 for index in range(len(self._history)))
        total_weight = sum(weights)
        latest = self._history[-1]
        return MappedFace(
            x=sum(face.x * weight for face, weight in zip(self._history, weights))
            / total_weight,
            y=sum(face.y * weight for face, weight in zip(self._history, weights))
            / total_weight,
            size=sum(face.size * weight for face, weight in zip(self._history, weights))
            / total_weight,
            marker=latest.marker,
            frame=latest.frame,
            observed_at=latest.observed_at,
        )

    def _interpolate(self, target: MappedFace, now: float) -> None:
        if self._estimate is None or self._last_seen_at is None:
            self._estimate = target
            self._velocity = (0.0, 0.0, 0.0)
            return
        config = self._config
        elapsed = max(now - self._last_seen_at, 0.001)
        alpha = config.interpolation_alpha
        previous = self._estimate
        estimate = MappedFace(
            x=previous.x + (target.x - previous.x) * alpha,
            y=previous.y + (target.y - previous.y) * alpha,
            size=previous.size + (target.size - previous.size) * alpha,
            marker=target.marker,
            frame=target.frame,
            observed_at=target.observed_at,
        )
        measured_velocity = (
            (estimate.x - previous.x) / elapsed,
            (estimate.y - previous.y) / elapsed,
            (estimate.size - previous.size) / elapsed,
        )
        old_velocity = self._velocity
        velocity_alpha = config.velocity_alpha
        self._velocity = (
            self._clamp_velocity(
                old_velocity[0] + (measured_velocity[0] - old_velocity[0]) * velocity_alpha,
                config.maximum_position_velocity,
            ),
            self._clamp_velocity(
                old_velocity[1] + (measured_velocity[1] - old_velocity[1]) * velocity_alpha,
                config.maximum_position_velocity,
            ),
            self._clamp_velocity(
                old_velocity[2] + (measured_velocity[2] - old_velocity[2]) * velocity_alpha,
                config.maximum_size_velocity,
            ),
        )
        self._estimate = estimate

    @staticmethod
    def _clamp_velocity(value: float, limit: float) -> float:
        return max(-limit, min(limit, value))

    def _reset_target(self) -> None:
        self._history.clear()
        self._estimate = None
        self._velocity = (0.0, 0.0, 0.0)
        self._zoom_sizes.clear()


class FaceAutoTracker:
    """Filtered, motion-aware face map with safe pulsed PTZ/zoom control."""

    __slots__ = (
        "_action_lock",
        "_alive",
        "_camera",
        "_clock",
        "_condition",
        "_config",
        "_faces",
        "_history",
        "_last_search_zoom_at",
        "_overlay_enabled",
        "_pending",
        "_sleeper",
        "_thread",
        "_tracking_enabled",
        "_tracking_enabled_at",
    )

    def __init__(
        self,
        camera: DoricCamera,
        config: TrackingConfig = TrackingConfig(),
        *,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self._camera = camera
        self._config = config
        self._clock = clock
        self._sleeper = sleeper
        self._action_lock = threading.Lock()
        self._condition = threading.Condition()
        self._faces: tuple[FaceDetection, ...] = ()
        self._history = HistoricalFaceMap(config)
        self._pending = False
        self._alive = True
        self._tracking_enabled = False
        self._tracking_enabled_at: float | None = None
        self._overlay_enabled = False
        self._last_search_zoom_at = -math.inf
        self._thread = threading.Thread(
            target=self._run,
            name="doric-face-tracker",
            daemon=True,
        )
        self._thread.start()

    @property
    def tracking_enabled(self) -> bool:
        with self._condition:
            return self._tracking_enabled

    @property
    def overlay_enabled(self) -> bool:
        with self._condition:
            return self._overlay_enabled

    def diagnostics(self) -> dict[str, object]:
        with self._action_lock:
            now = self._clock()
            target = self._history.snapshot(now)
            age = self._history.seconds_since_seen(now)
            return {
                "filtered_face": (
                    [
                        target.field0,
                        target.field1,
                        target.field2,
                        target.field3,
                        target.field4,
                    ]
                    if target is not None
                    else None
                ),
                "history_samples": self._history.sample_count,
                "zoom_window_samples": self._history.zoom_confirmation_count,
                "zoom_ready": (
                    self._history.zoom_confirmed(target.field2 - self._config.target_face_size)
                    if target is not None
                    else False
                ),
                "face_lost_seconds": round(age, 2) if math.isfinite(age) else None,
            }

    def update_faces(self, faces: tuple[FaceDetection, ...]) -> None:
        """Replace stale detections; the worker handles only the newest frame."""
        with self._condition:
            self._faces = faces
            self._pending = True
            self._condition.notify()

    def set_tracking(self, enabled: bool) -> None:
        with self._condition:
            changed = self._tracking_enabled != enabled
            self._tracking_enabled = enabled
            if enabled and changed:
                self._tracking_enabled_at = self._clock()
            elif not enabled:
                self._tracking_enabled_at = None
            self._pending = enabled
            self._condition.notify()
        if not enabled:
            with self._action_lock:
                self._stop_motion()

    def set_overlay(self, enabled: bool) -> None:
        with self._condition:
            self._overlay_enabled = enabled
            self._pending = True
            self._condition.notify()
        if not enabled:
            with self._action_lock:
                self._camera.clear_osd()

    def close(self) -> None:
        with self._condition:
            self._alive = False
            self._condition.notify()
        self._thread.join(timeout=2)
        with self._action_lock:
            self._stop_motion()

    def _run(self) -> None:
        logger = logging.getLogger("face-tracker")
        while True:
            with self._condition:
                while self._alive and not self._pending:
                    self._condition.wait(timeout=0.25)
                    if self._tracking_enabled and self._search_zoom_due(self._clock()):
                        break
                if not self._alive:
                    return
                faces = self._faces
                had_face_update = self._pending
                self._pending = False
            try:
                with self._action_lock:
                    with self._condition:
                        tracking_enabled = self._tracking_enabled
                        overlay_enabled = self._overlay_enabled
                    now = self._clock()
                    if had_face_update:
                        target, matched = self._history.update(faces, now)
                    else:
                        target = self._history.snapshot(now)
                        matched = False

                    map_changed = False
                    if tracking_enabled and matched and target is not None:
                        map_changed = self._track_face(target)
                    elif tracking_enabled and self._search_zoom_due(now):
                        map_changed = self._search_zoom_out(now)

                    if overlay_enabled and (had_face_update or map_changed):
                        translated_target = self._history.snapshot(self._clock())
                        self._camera.draw_detected_faces(
                            (translated_target,) if translated_target is not None else ()
                        )
            except DoricCameraError as error:
                logger.warning("face worker command failed: %s", error)

    def select_target(
        self,
        faces: tuple[FaceDetection, ...],
    ) -> FaceDetection | None:
        """Choose the largest credible detection for initial acquisition."""
        candidates = (
            face for face in faces if face.field2 >= self._config.minimum_face_size
        )
        return max(candidates, key=lambda face: face.field2, default=None)

    def _track_face(self, face: FaceDetection) -> bool:
        config = self._config
        face_center_x = face.field0 + face.field2 // 2
        face_center_y = face.field1 + face.field2 // 2
        error_x = face_center_x - config.frame_width // 2
        error_y = face_center_y - config.frame_height // 2

        horizontal = 0 if abs(error_x) <= config.horizontal_deadband else error_x
        vertical = 0 if abs(error_y) <= config.vertical_deadband else error_y
        zoom_error = face.field2 - config.target_face_size
        zoom_allowed = (
            abs(error_x) <= config.zoom_gate_horizontal
            and abs(error_y) <= config.zoom_gate_vertical
            and self._history.zoom_confirmed(zoom_error)
        )
        zoom = (
            zoom_error
            if zoom_allowed and abs(zoom_error) > config.zoom_deadband
            else 0
        )
        if not any((horizontal, vertical, zoom)):
            return False

        motion_started = False
        zoom_started = False
        offset_x = 0.0
        offset_y = 0.0
        scale = 1.0
        try:
            if horizontal and vertical:
                pan_speed = self._scaled_speed(horizontal, config.frame_width // 2)
                tilt_speed = self._scaled_speed(vertical, config.frame_height // 2)
                if vertical < 0 and horizontal < 0:
                    self._camera.move_up_left(pan_speed, tilt_speed)
                elif vertical < 0:
                    self._camera.move_up_right(pan_speed, tilt_speed)
                elif horizontal < 0:
                    self._camera.move_down_left(pan_speed, tilt_speed)
                else:
                    self._camera.move_down_right(pan_speed, tilt_speed)
                offset_x = self._image_pan_offset(horizontal, pan_speed)
                offset_y = self._image_tilt_offset(vertical, tilt_speed)
                motion_started = True
            elif horizontal:
                speed = self._scaled_speed(horizontal, config.frame_width // 2)
                if horizontal < 0:
                    self._camera.pan_left(speed)
                else:
                    self._camera.pan_right(speed)
                offset_x = self._image_pan_offset(horizontal, speed)
                motion_started = True
            elif vertical:
                speed = self._scaled_speed(vertical, config.frame_height // 2)
                if vertical < 0:
                    self._camera.tilt_up(speed)
                else:
                    self._camera.tilt_down(speed)
                offset_y = self._image_tilt_offset(vertical, speed)
                motion_started = True

            if zoom:
                speed = self._scaled_speed(zoom, config.target_face_size)
                zoom_change = config.zoom_scale_per_speed_second * speed * config.pulse_seconds
                if zoom < 0:
                    self._camera.zoom_in(speed)
                    scale = 1.0 + zoom_change
                else:
                    self._camera.zoom_out(speed)
                    scale = 1.0 / (1.0 + zoom_change)
                zoom_started = True
            self._sleeper(config.pulse_seconds)
        finally:
            if motion_started:
                self._camera.stop_pan_tilt()
            if zoom_started:
                self._camera.stop_zoom()

        self._history.translate_camera_motion(
            offset_x=offset_x,
            offset_y=offset_y,
            scale=scale,
        )
        if zoom_started:
            self._history.consume_zoom_confirmation()
        return True

    def _search_zoom_out(self, now: float) -> bool:
        config = self._config
        position = self._camera.latest_position
        capabilities = self._camera.latest_capabilities
        if (
            position is not None
            and capabilities is not None
            and position.zoom >= capabilities.zoom_max
        ):
            self._last_search_zoom_at = now
            return False

        self._last_search_zoom_at = now
        scale_change = (
            config.zoom_scale_per_speed_second
            * config.search_zoom_speed
            * config.search_zoom_pulse_seconds
        )
        self._camera.zoom_out(config.search_zoom_speed)
        try:
            self._sleeper(config.search_zoom_pulse_seconds)
        finally:
            self._camera.stop_zoom()
        self._history.translate_camera_motion(scale=1.0 / (1.0 + scale_change))
        self._history.consume_zoom_confirmation()
        return True

    def _search_zoom_due(self, now: float) -> bool:
        with self._condition:
            enabled_at = self._tracking_enabled_at
        if enabled_at is None:
            return False
        age = self._history.seconds_since_seen(now)
        if not math.isfinite(age):
            age = now - enabled_at
        return (
            age >= self._config.no_face_zoom_delay
            and now - self._last_search_zoom_at >= self._config.no_face_zoom_interval
        )

    def _image_pan_offset(self, error: int, speed: int) -> float:
        distance = (
            self._config.translation_pixels_per_speed_second
            * speed
            * self._config.pulse_seconds
        )
        return distance if error < 0 else -distance

    def _image_tilt_offset(self, error: int, speed: int) -> float:
        distance = (
            self._config.translation_pixels_per_speed_second
            * speed
            * self._config.pulse_seconds
        )
        return distance if error < 0 else -distance

    def _scaled_speed(self, error: int, span: int) -> int:
        config = self._config
        ratio = min(abs(error) / max(span, 1), 1.0)
        return round(
            config.minimum_speed
            + ratio * (config.maximum_speed - config.minimum_speed)
        )

    def _stop_motion(self) -> None:
        if not self._camera.connected:
            return
        try:
            self._camera.stop_pan_tilt()
            self._camera.stop_zoom()
        except DoricCameraError:
            logging.getLogger("face-tracker").debug("camera disconnected while stopping")


class CameraControlService:
    """Validated JSON command facade around ``DoricCamera``."""

    __slots__ = ("_camera", "_faces", "_last_callback", "_lock", "_tracker")

    def __init__(self, camera: DoricCamera) -> None:
        self._camera = camera
        self._faces: tuple[FaceDetection, ...] = ()
        self._last_callback: str | None = None
        self._lock = threading.RLock()
        self._tracker = FaceAutoTracker(camera)
        camera.add_callback_handler(self._on_callback)

    def close(self) -> None:
        self._camera.remove_callback_handler(self._on_callback)
        self._tracker.close()

    def state(self) -> dict[str, object]:
        status = self._camera.latest_status
        position = self._camera.latest_position
        capabilities = self._camera.latest_capabilities
        with self._lock:
            faces = self._faces
            last_callback = self._last_callback
        error = self._camera.last_error
        tracker = self._tracker.diagnostics()
        return {
            "connected": self._camera.connected,
            "address": self._camera.address,
            "last_error": str(error) if error is not None else None,
            "last_callback": last_callback,
            "auto_tracking": self._tracker.tracking_enabled,
            "face_overlay": self._tracker.overlay_enabled,
            "tracker": tracker,
            "status": (
                {
                    "flipped": status.flipped,
                    "mirrored": status.mirrored,
                    "focus_mode": status.focus_mode,
                    "powered": status.powered,
                    "upside_down": status.upside_down,
                }
                if status is not None
                else None
            ),
            "position": (
                {
                    "pan": position.pan,
                    "tilt": position.tilt,
                    "zoom": position.zoom,
                    "focus": position.focus,
                }
                if position is not None
                else None
            ),
            "capabilities": (
                {
                    "camera_id": capabilities.camera_id,
                    "serial_number": capabilities.serial_number,
                    "software_id": capabilities.software_id,
                    "pan": [capabilities.pan_min, capabilities.pan_max],
                    "tilt": [capabilities.tilt_min, capabilities.tilt_max],
                    "zoom": [capabilities.zoom_min, capabilities.zoom_max],
                    "focus": [capabilities.focus_min, capabilities.focus_max],
                }
                if capabilities is not None
                else None
            ),
            "faces": [
                [face.field0, face.field1, face.field2, face.field3, face.field4]
                for face in faces
            ],
        }

    def execute(self, request: dict[str, object]) -> dict[str, object]:
        command = _required_string(request, "command")
        if command == "move":
            self._move(
                _required_string(request, "direction"),
                _integer(request, "speed", minimum=0),
            )
        elif command == "stop_pan_tilt":
            self._camera.stop_pan_tilt()
        elif command == "zoom":
            self._zoom(
                _required_string(request, "direction"),
                _integer(request, "speed", minimum=0),
            )
        elif command == "stop_zoom":
            self._camera.stop_zoom()
        elif command == "focus":
            self._focus(
                _required_string(request, "direction"),
                _integer(request, "speed", minimum=0),
            )
        elif command == "stop_focus":
            self._camera.stop_focus()
        elif command == "autofocus":
            self._camera.trigger_autofocus()
        elif command == "position":
            self._set_position(request)
        elif command == "home":
            self._camera.reset_pan_tilt()
        elif command == "refresh":
            self._camera.refresh_state()
        elif command == "face_detection":
            self._camera.start_face_detection()
        elif command == "auto_tracking":
            enabled = _boolean(request, "enabled")
            if enabled:
                self._camera.start_face_detection()
            self._tracker.set_tracking(enabled)
        elif command == "face_overlay":
            enabled = _boolean(request, "enabled")
            if enabled:
                self._camera.start_face_detection()
            self._tracker.set_overlay(enabled)
        elif command == "draw_faces":
            with self._lock:
                faces = self._faces
            if not faces:
                raise ValueError("no face callback has been received")
            self._camera.draw_detected_faces(faces)
        elif command == "clear_osd":
            self._camera.clear_osd()
        elif command == "osd_text":
            self._camera.show_osd_text(
                _required_string(request, "text"),
                _integer(request, "x"),
                _integer(request, "y"),
                _integer(request, "width", minimum=0),
                _integer(request, "height", minimum=0),
            )
        elif command == "speakertrack":
            if _boolean(request, "enabled"):
                self._camera.enable_speakertrack()
            else:
                self._camera.disable_speakertrack()
        elif command == "hunter_mode":
            if _boolean(request, "enabled"):
                self._camera.enable_hunter_mode()
            else:
                self._camera.disable_hunter_mode()
        elif command == "power":
            self._power(_required_string(request, "action"))
        else:
            raise ValueError(f"unsupported command: {command}")
        return self.state()

    def _on_callback(self, callback: DoricCallback) -> None:
        faces: tuple[FaceDetection, ...] | None = None
        if callback.method is HalleyObserverMethod.FACES and isinstance(
            callback.payload, tuple
        ):
            faces = tuple(
                item for item in callback.payload if isinstance(item, FaceDetection)
            )
        with self._lock:
            self._last_callback = callback.method.name.lower()
            if faces is not None:
                self._faces = faces
        if faces is not None:
            self._tracker.update_faces(faces)

    def _move(self, direction: str, speed: int) -> None:
        if direction == "left":
            self._camera.pan_left(speed)
        elif direction == "right":
            self._camera.pan_right(speed)
        elif direction == "up":
            self._camera.tilt_up(speed)
        elif direction == "down":
            self._camera.tilt_down(speed)
        elif direction == "up_left":
            self._camera.move_up_left(speed, speed)
        elif direction == "up_right":
            self._camera.move_up_right(speed, speed)
        elif direction == "down_left":
            self._camera.move_down_left(speed, speed)
        elif direction == "down_right":
            self._camera.move_down_right(speed, speed)
        else:
            raise ValueError(f"unsupported movement direction: {direction}")

    def _zoom(self, direction: str, speed: int) -> None:
        if direction == "in":
            self._camera.zoom_in(speed)
        elif direction == "out":
            self._camera.zoom_out(speed)
        else:
            raise ValueError(f"unsupported zoom direction: {direction}")

    def _focus(self, direction: str, speed: int) -> None:
        if direction == "near":
            self._camera.focus_near(speed)
        elif direction == "far":
            self._camera.focus_far(speed)
        else:
            raise ValueError(f"unsupported focus direction: {direction}")

    def _set_position(self, request: dict[str, object]) -> None:
        values = {
            name: _optional_integer(request, name)
            for name in ("pan", "tilt", "zoom", "focus")
        }
        if all(value is None for value in values.values()):
            raise ValueError("position requires pan, tilt, zoom, or focus")
        self._camera.set_position(
            pan=values["pan"],
            tilt=values["tilt"],
            zoom=values["zoom"],
            focus=values["focus"],
        )

    def _power(self, action: str) -> None:
        if action == "on":
            self._camera.power_on()
        elif action == "off":
            self._camera.power_off()
        elif action == "reboot":
            self._camera.reboot()
        else:
            raise ValueError(f"unsupported power action: {action}")


class CameraHTTPServer(ThreadingHTTPServer):
    """HTTP server carrying camera state needed by request handlers."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: tuple[str, int],
        controller: CameraControlService,
        page: bytes,
        token: str,
    ) -> None:
        self.controller = controller
        self.page = page
        self.token = token
        super().__init__(address, CameraRequestHandler)


class CameraRequestHandler(BaseHTTPRequestHandler):
    server_version = "DoricCameraExample/1.0"

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if path == "/":
            self._send_bytes(HTTPStatus.OK, self._camera_server.page, "text/html; charset=utf-8")
        elif path == "/api/state":
            self._send_json(HTTPStatus.OK, self._camera_server.controller.state())
        else:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:
        if urlsplit(self.path).path != "/api/command":
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        supplied_token = self.headers.get("X-Control-Token", "")
        if not hmac.compare_digest(supplied_token, self._camera_server.token):
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "invalid control token"})
            return
        try:
            request = self._read_json_object()
            result = self._camera_server.controller.execute(request)
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as error:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(error)})
            return
        except DoricCameraError as error:
            self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(error)})
            return
        self._send_json(HTTPStatus.OK, result)

    def log_message(self, format: str, *args: object) -> None:
        logging.getLogger("web").info("%s - %s", self.client_address[0], format % args)

    @property
    def _camera_server(self) -> CameraHTTPServer:
        return cast(CameraHTTPServer, self.server)

    def _read_json_object(self) -> dict[str, object]:
        content_length = self.headers.get("Content-Length")
        if content_length is None:
            raise ValueError("Content-Length is required")
        try:
            size = int(content_length)
        except ValueError as error:
            raise ValueError("invalid Content-Length") from error
        if not 0 < size <= MAX_REQUEST_SIZE:
            raise ValueError(f"request size must be 1..{MAX_REQUEST_SIZE} bytes")
        parsed: object = json.loads(self.rfile.read(size).decode("utf-8"))
        if not isinstance(parsed, dict) or not all(
            isinstance(key, str) for key in parsed
        ):
            raise ValueError("JSON request must be an object with string keys")
        return {str(key): value for key, value in parsed.items()}

    def _send_json(self, status: HTTPStatus, value: object) -> None:
        body = json.dumps(value, separators=(",", ":")).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8")

    def _send_bytes(
        self,
        status: HTTPStatus,
        body: bytes,
        content_type: str,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; "
            "script-src 'self' 'unsafe-inline'; connect-src 'self'; "
            "img-src 'self' data:; frame-ancestors 'none'",
        )
        self.end_headers()
        self.wfile.write(body)


def _required_string(request: dict[str, object], name: str) -> str:
    value = request.get(name)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _integer(
    request: dict[str, object],
    name: str,
    *,
    minimum: int | None = None,
) -> int:
    value = request.get(name)
    if type(value) is not int:
        raise ValueError(f"{name} must be an integer")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be at least {minimum}")
    return value


def _optional_integer(request: dict[str, object], name: str) -> int | None:
    value = request.get(name)
    if value is None:
        return None
    if type(value) is not int:
        raise ValueError(f"{name} must be an integer or null")
    return value


def _boolean(request: dict[str, object], name: str) -> bool:
    value = request.get(name)
    if type(value) is not bool:
        raise ValueError(f"{name} must be a boolean")
    return value


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--camera", required=True, help="camera IPv4/hostname or scoped IPv6")
    parser.add_argument("--host", default="127.0.0.1", help="web bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="web port (default: 8080)")
    parser.add_argument("--verbose", action="store_true", help="enable debug logging")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    if not WEB_PAGE.is_file():
        logging.getLogger("web").error("missing web page: %s", WEB_PAGE)
        return 1

    token = secrets.token_urlsafe(32)
    page = WEB_PAGE.read_text(encoding="utf-8").replace("__CONTROL_TOKEN__", token).encode("utf-8")
    camera = DoricCamera(args.camera)
    controller = CameraControlService(camera)
    server: CameraHTTPServer | None = None
    try:
        camera.connect()
        server = CameraHTTPServer((args.host, args.port), controller, page, token)
        logging.getLogger("web").info(
            "control surface: http://%s:%d (camera=%s)",
            args.host,
            server.server_address[1],
            args.camera,
        )
        server.serve_forever()
    except DoricCameraError as error:
        logging.getLogger("web").error("camera connection failed: %s", error)
        return 1
    except OSError as error:
        logging.getLogger("web").error("web server failed: %s", error)
        return 1
    except KeyboardInterrupt:
        logging.getLogger("web").info("stopping")
    finally:
        if server is not None:
            server.server_close()
        controller.close()
        camera.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
