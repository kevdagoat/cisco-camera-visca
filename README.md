# Cisco camera VISCA bridge

Tooling for using Cisco TTC8-07 / Precision HD cameras without their original codec.

Tested on
- Cisco Precision 60 TTC8-07 (working)

Based on the great work done by ajaksalad (https://github.com/ajaksalad/cisco-camera-control)
I helped Codex reverse engineer the firmware, decompile the HalleyController binary and decode the DORIC protocol.

> [!IMPORTANT]
> I did not write any of the code in this repo. This is vibe slop!

## 1. Provision the camera

Uploads the working FW vers to the camera

```bash
uv run cisco-camera-provision 10.0.0.92
```

Provisioning takes roughly 3 minutes. The camera's DHCP address may change after reboot.

Useful options:

```bash
uv run cisco-camera-provision --help
uv run cisco-camera-provision CAMERA --verbose
uv run cisco-camera-provision CAMERA \
  --cppmf-session path/to/cppmf_session.bin \
  --doric-session path/to/doric_session.bin
```

The command validates both capture files before connecting and returns nonzero if either upload fails. Do not interrupt it: a partial replay may leave the camera unprovisioned until retried. The unified equivalent is `uv run cisco-camera-visca provision CAMERA`.

## Discover cameras

Use the camera firmware's native NOD discovery protocol:

```bash
uv run cisco-camera-visca discover
```

The command sends the recovered `NOD` probe to IPv6 link-local all-nodes multicast (`ff02::1`, UDP `13491`) on every local interface, collects unicast identity indications, and checks TCP `13496` to identify DORIC-capable cameras. Results include the directly usable scoped IPv6 address, interface, node name, numeric device type, and DORIC availability.

```bash
uv run cisco-camera-visca discover --interface Ethernet
uv run cisco-camera-visca discover --interface 3 --timeout 4
uv run cisco-camera-visca discover --json
uv run cisco-camera-visca discover --no-verify-doric
```

Discovery is link-local and does not cross routers. On hosts with several Ethernet/VPN/virtual adapters, selecting the camera-facing interface avoids irrelevant multicast probes. Firmware can disable the peripheral-pairing service after pairing; a paired camera may therefore remain reachable by known IP on DORIC while no longer answering NOD probes.

## VISCA TCP bridge

Expose the DORIC camera to standard VISCA controllers, switchers, OBS integrations, and automation tools:

```bash
uv run cisco-camera-visca bridge 10.0.0.93
```

The bridge listens on `127.0.0.1:5678` by default. It auto-detects raw TCP VISCA (`FF`-terminated packets) and Sony's 8-byte VISCA-over-IP framing carried over TCP. Supported translations include continuous and diagonal pan/tilt, stop, absolute/relative position, home/reset, zoom, focus, autofocus, power, position/zoom/focus/power inquiries, and 64 process-local presets. Commands receive VISCA ACK/completion or standard syntax/not-executable errors. Movement is stopped when a TCP client disconnects.

Useful options:

```bash
uv run cisco-camera-visca bridge CAMERA --help
uv run cisco-camera-visca bridge CAMERA --port 5678 --protocol raw
uv run cisco-camera-visca bridge CAMERA --max-speed 8 --position-digits 4
```

Network exposure must be deliberate because VISCA has no authentication:

```bash
uv run cisco-camera-visca bridge CAMERA --host 0.0.0.0
```

`--position-digits 4` uses classic signed VISCA pan/tilt coordinates (`pan ±2448`, `tilt ±1296`) mapped onto the camera's reported native capabilities. Five-nibble packets are accepted for absolute/relative commands; use `--position-digits 5` when a controller expects five-nibble inquiry replies. Zoom `0000..4000` maps from optical wide to tele while accounting for DORIC's reversed native zoom axis.

## Camera control API

`DoricCamera` handles TCP/TLS, DORIC negotiation, thread-safe commands, background callback decoding, and cached status/position/capabilities:

```python
from cisco_camera_visca.doric import DoricCamera

with DoricCamera("10.0.0.93") as camera:
    camera.set_position(pan=1000, tilt=-500, zoom=5000)
    camera.pan_left(5)
    camera.stop_pan_tilt()
    camera.zoom_in(5)
    camera.stop_zoom()

    callback = camera.next_callback(timeout=2)
    print(callback.method, callback.payload)
    print(camera.latest_position)
```

Callback handlers run on the reader thread and must not block:

```python
camera.add_callback_handler(lambda event: print(event))
```

All 44 recovered `HalleyController` methods are exposed, including OSD text/squares, hunter crop/mode, speaker tracking, face detection, diagonal movement, focus controls, LEDs, configuration, power, and raw `send_command()` access.

Face callbacks can be drawn through the camera OSD:

```python
from cisco_camera_visca.doric import FaceDetection, HalleyObserverMethod

camera.start_face_detection()
event = camera.next_callback(timeout=5)
if event.method is HalleyObserverMethod.FACES and isinstance(event.payload, tuple):
    faces = (face for face in event.payload if isinstance(face, FaceDetection))
    camera.draw_detected_faces(faces)
```

Live walk calibration mapped the five face integers as `x`, `y`, square `size`, an unknown `0..6` value, and a detector-frame sequence. Coordinates use a 1920×1080 canvas. `draw_detected_face()` sends `(x, y, size, size)` to the camera OSD.

### Web control example

Run the dependency-free local control surface:

```bash
uv run python examples/web_control.py --camera 10.0.0.93
```

Then open <http://127.0.0.1:8080>. It provides hold-to-drive PTZ/zoom/focus controls, absolute native positioning, keyboard arrows, telemetry, and guarded power actions. **Auto tracking** rejects tiny detections, associates nearby boxes to the existing target, rejects transient outliers, and combines a weighted six-frame average with EMA/velocity interpolation. Historical boxes are translated and scaled after commanded pan/tilt/zoom movement so the map remains useful while waiting for the camera's next ~1 Hz detection. Gentler speed-1..4, 0.45-second pulses reduce start/stop jerk. Zoom changes require a near-centered target plus a four-sample window where at least three face sizes agree within 5%; confirmations reset after every zoom pulse. After three seconds without a face, the tracker slowly pulses zoom-out to widen the search. **Device boxes** independently draws the current filtered/historical target on the camera OSD in real time.

The server binds only to `127.0.0.1` by default and embeds a random per-process control token. To deliberately expose it on a trusted management LAN:

```bash
uv run python examples/web_control.py \
  --camera fe80::277:8dff:fe90:343a%br0 \
  --host 0.0.0.0 \
  --port 8080
```
