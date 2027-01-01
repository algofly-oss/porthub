# VKeyboard

VKeyboard is an embedded `/home?view=keyboard` workspace. Its Rust routes run in
`porthub-core`; desktop input is an optional module of the existing `porthub`
executable. There is no additional runtime container, Python speech service, or
second client installation. The desktop module opens its authenticated broker
connection, but creates no input injector until an owner connects and sends input.

## Desktop control and local policy

Install the updated server and agent. Desktop startup metadata is registered
alongside the CLI. Headless machines cannot supply a graphical clipboard or
focused window. On an already logged-in desktop, start the module with:

```sh
porthub keyboard enable
porthub keyboard status
porthub keyboard disable
# On macOS, inspect the exact executable's Accessibility permission:
porthub keyboard permissions
# Request the OS prompt explicitly if access is missing:
porthub keyboard permissions --request
# Select one account when there are several registrations:
porthub keyboard enable --registration UNIQUE_MACHINE_OR_REGISTRATION_PREFIX
# Per-user agent installations:
porthub keyboard enable --user
```

On macOS, enable the current executable in System Settings → Privacy & Security
→ Accessibility. `permissions` prints its full resolved path and checks access
without sending input; it does not display a prompt unless `--request` is used.
Ad-hoc signed releases have version-specific identities, so an existing entry
for an older PortHub binary may not authorize a newly installed release. The
desktop module asks at most once per process and continues checking for access
on later input after you grant it. PortHub never changes macOS permission records.

Capabilities are permitted by default. A local disable is persisted beside the
registration, survives updates, and revokes existing broker streams. The portal
cannot re-enable it. Local broker access is restricted to the enrolled OS user,
service identity, or an OS administrator using PortHub's existing peer checks.

```sh
porthub features list
porthub features disable keyboard
porthub features disable auto-update
porthub features enable auto-update
porthub features disable metrics
porthub features disable images
porthub features disable terminal
porthub features disable expose
porthub features disable public-forwarding
porthub features disable private-network
porthub features disable direct-connections
```

Each command accepts `--registration` and `--user`. These are capability gates;
enabling one does not open a port, grant private-network permission, start a
terminal session, or override the private module's existing enabled setting.
Explicitly requested manual updates remain available when automatic updates are
disabled. Disabling public forwarding stops the managed server-defined mappings;
standalone local `porthub forward` jobs remain explicit OS-user actions.

Only a machine's account owner can control it. A private-network rule or workspace
membership does not grant keyboard access. One portal controls a target at a time.
Connecting from another device in the same account takes control and disconnects
the previous controller. The desktop releases held input and closes the old direct
channel during handoff; late commands from the previous controller are ignored.
Keyboard, mouse and clipboard commands are bounded, ephemeral and never stored in
MongoDB or logs. Disconnects release held input; a five-second idle guard releases
keys/buttons whose release was lost. Commands are acknowledged and deduplicated
across direct/relay fallback. An acknowledgement timeout does not blindly repeat
input that may already have executed.

**Type text** enters text directly. **Update clipboard** changes the selected
client's clipboard. **Paste text** updates that clipboard then invokes the normal
paste shortcut in the focused application. **Paste remote clipboard** uses its
existing contents. Paste does not send Enter. Newlines within supplied text retain
the target application's usual paste semantics. Linux X11 terminals use
Ctrl+Shift+V; other applications use Ctrl+V, or Command+V on macOS.

Linux X11 injection uses the native Rust XTest backend. Wayland injection uses a
native Rust uinput device and requires a local OS grant; clipboard updates do not
require uinput. To grant the logged-in local user access through udev:

```sh
printf '%s\n' 'KERNEL=="uinput", TAG+="uaccess"' | sudo tee /etc/udev/rules.d/60-porthub-keyboard.rules
printf '%s\n' uinput | sudo tee /etc/modules-load.d/porthub-keyboard.conf
sudo modprobe uinput
sudo udevadm control --reload
sudo udevadm trigger --name-match=uinput
```

Wayland direct typing uses a US layout; use clipboard paste for Unicode. macOS
requires Accessibility permission. Windows runs input in the logged-in user's
session rather than in the system service's isolated desktop. No local OS grant
is made from a portal request.

## Local discovery

The portal stays on the address where it was opened. It negotiates a reliable
ordered WebRTC data channel using authenticated gateway signaling and local ICE
host candidates. No Wi-Fi detection, browser redirect, LAN scan, or public
STUN/TURN service is involved. DTLS binds the direct connection to the negotiated
peer. If local ICE fails, the existing gateway WebSocket carries the same bounded
input protocol. Losing the authenticated control connection also closes the local
channel. Local direct-network policy gates discovery; it cannot override a
private-network routing policy that requires gateway traffic.

## Dictation and models

VKeyboard defaults to **TinyASR English**. Existing Whisper Tiny selections
migrate automatically, preserving the dictation switch. In **General → Dictation**
leave **Use browser for dictation** on (default) or turn it off to always use the server on this device.

VKeyboard keeps listening when you switch workspace views or browser tabs.
The original client continues to receive live typing. Use **Stop mic** in the
navigation bar or return to VKeyboard to finish. Mobile browsers may suspend
microphone capture in the background.

In **Terminals**, open the blue terminal icon on the active tab and choose
**Dictate into terminal**. The icon turns red on the receiving tab. Click
the red icon to finish. Press Enter yourself to run a command.

Dictation keeps listening across browser tabs. Switching terminal tabs or
panes sends new speech to the focused shell, even when broadcast input is on.
Words already spoken finish in their original shell. PortHub discards pending
text if that shell disconnects or reconnects. Leaving the Terminals workspace
ends terminal dictation. A browser may suspend audio capture in the background.

The browser starts a WebAssembly worker on microphone use. It fetches the
runtime, English weights and Silero voice detector from the authenticated
PortHub API under `/api/keyboard/speech/tinyasr/v1/` (about 36 MB, privately
cacheable). The production image includes all three checksum-pinned files.
For development, run `docker build --target tinyasr-assets --output type=local,dest=/tmp/speech .`
and set `PORTHUB_TINYASR_DIR=/tmp/speech/tinyasr` for the API.

Audio is mono 16 kHz PCM. The browser splits speech at pauses, limits queued
segments and keeps recordings in memory. Successful local recognition sends
only the resulting text to the keyboard client. When the browser lacks support,
initialization takes over three seconds after a pause, or transcription exceeds
its time budget (1.5–6 seconds depending on segment length), PortHub sends that
segment once to Core for native English recognition. Server mode sends audio
directly to Core and skips the browser download.

Core loads one model on demand and releases it after 60 seconds idle, on
disable, on model changes or on explicit unload. Server recognition runs in
the existing Core process with up to four CPU threads. Administrators can also
select optional server models using the embedded `transcribe-cpp` engine.

The optional library includes Whisper Base, Small and large-v3 Turbo, Moonshine Tiny
and Base, Canary 180M Flash and Parakeet Unified English. The UI lists the exact
download size, languages, translation support, installation state and download
progress. Model weights are obtained from the same pinned Hugging Face URLs as
[Handy's catalog](https://github.com/cjpais/Handy/blob/main/src-tauri/src/catalog/catalog.json).
Every download is streamed, checked against its pinned size and SHA-256, then
atomically published. Model licenses remain those of their respective sources.

TinyASR uses CPU. Default builds support CPU. GPU builds additionally enable `speech-cuda` or
`speech-vulkan`; the UI offers GPU only when the native engine enumerates an
actual GPU device. CPU can still be selected explicitly in a GPU build. Use CPU
for the final deployments on both URM2 and Luna. GPU is tested separately on Luna;
production uses CPU-only artifacts without GPU passthrough. Other installations
can build GPU support for the same core. No second model server or runtime
container is needed. CUDA may retain driver/context allocations even after
model weights are released; CPU-only builds avoid this overhead.

`PORTHUB_SPEECH_MODEL_DIR` defaults to `/data/speech-models`, within the existing
persistent volume. Keep it writable by the core user. Do not overwrite loaded
model files in place. The existing core privilege and mount restrictions remain.

## Browser flashing

Open **VKeyboard → Flash a board** in desktop Chrome or Edge over HTTPS. Select
a USB board, install ESP32 or ESP32-C3 firmware, and save Wi-Fi and PortHub
settings. Pair the board's Bluetooth name with the target computer, tablet or
phone. It appears among the account's VKeyboard clients. The target needs no
PortHub installation. A board cannot write a computer's clipboard; its supported
text must be entered as Bluetooth HID keystrokes.

Firmware is built from `firmware/keyboard`, adapted from the standalone tool's
ESP-IDF implementation. The backend, ownership, command routing and enrollment
are Rust implementations. Board credentials are unique and revocable, stored
hashed on the server, and provisioned through the chosen serial connection.
Wi-Fi credentials and enrollment tokens are never saved in browser storage.
Disabling/deleting a board revokes its server connection.

Flashing happens in the browser with locally served esptool-js 0.7.0. Firmware
checksums are verified before writing and the connected chip must match the
selected image. Updates preserve the NVS/calibration partition and Bluetooth
pairing by default. Build-time firmware generation adds no runtime service:

```sh
python3 scripts/build-keyboard-firmware.py
# Then build/export the UI; the generated files are bundled into its artifact.
```

The default firmware directory is `<ui_root>/keyboard-firmware`, or
`/data/keyboard-firmware` without a static UI. `PORTHUB_KEYBOARD_FIRMWARE_DIR`
can override it. No physical board is flashed by server deployment or tests.
