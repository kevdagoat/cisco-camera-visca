import logging
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cisco_camera_visca.provision import (
    CPPMF_PORT,
    DORIC_PORT,
    ProvisionError,
    UploadResult,
    main,
    provision_camera,
)


class ProvisionCameraTests(unittest.TestCase):
    def setUp(self) -> None:
        self._logger = logging.getLogger("test.provision")

    def test_missing_session_fails_before_upload(self) -> None:
        missing = Path("does-not-exist.bin")

        with patch("cisco_camera_visca.provision.upload_session") as upload:
            with self.assertRaisesRegex(ProvisionError, "session file not found"):
                provision_camera(
                    "192.0.2.10",
                    missing,
                    missing,
                    startup_delay=0,
                    logger=self._logger,
                )

        upload.assert_not_called()

    def test_replays_both_sessions_on_expected_ports(self) -> None:
        calls: list[tuple[str, int]] = []

        def fake_upload(
            target: str,
            spec,
            *,
            connect_timeout: float,
            logger: logging.Logger,
        ) -> UploadResult:
            self.assertEqual(target, "192.0.2.10")
            self.assertEqual(connect_timeout, 3)
            self.assertIs(logger, self._logger)
            calls.append((spec.label, spec.port))
            return UploadResult(spec.label, spec.path.stat().st_size, 0.1)

        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            cppmf = directory / "cppmf.bin"
            doric = directory / "doric.bin"
            cppmf.write_bytes(b"cppmf")
            doric.write_bytes(b"doric")
            with patch("cisco_camera_visca.provision.upload_session", side_effect=fake_upload):
                results = provision_camera(
                    "192.0.2.10",
                    cppmf,
                    doric,
                    connect_timeout=3,
                    startup_delay=0,
                    cppmf_settle=0,
                    doric_settle=0,
                    logger=self._logger,
                )

        self.assertCountEqual(calls, [("cppmf", CPPMF_PORT), ("doric", DORIC_PORT)])
        self.assertEqual(tuple(result.label for result in results), ("cppmf", "doric"))

    def test_worker_failure_becomes_provision_error(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            capture = Path(temporary_directory) / "capture.bin"
            capture.write_bytes(b"capture")
            with patch(
                "cisco_camera_visca.provision.upload_session",
                side_effect=ProvisionError("camera refused upload"),
            ):
                with self.assertRaisesRegex(ProvisionError, "camera refused upload"):
                    provision_camera(
                        "192.0.2.10",
                        capture,
                        capture,
                        startup_delay=0,
                        logger=self._logger,
                    )

    def test_main_returns_failure_status(self) -> None:
        with patch(
            "cisco_camera_visca.provision.provision_camera",
            side_effect=ProvisionError("failed"),
        ):
            status = main(["192.0.2.10"])

        self.assertEqual(status, 1)


if __name__ == "__main__":
    unittest.main()
