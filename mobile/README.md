# PortHub for Android and iOS

The Flutter app registers a phone as a private network client. Apps on the phone can use authorized IPv4 addresses and private names such as `desk.phub`. Phone port publishing is out of scope.

## First connection

1. In **Machines**, create a new machine for this phone. Choose its group as usual. In **Client Setup**, select **Android** or **iOS**.
2. Install the app from the administrator’s link. A portal build can supply HTTPS download or invitation links through `NEXT_PUBLIC_PORTHUB_ANDROID_URL` and `NEXT_PUBLIC_PORTHUB_IOS_URL`. These are public build settings. Keep enrollment tickets out of them.
3. Click **Create QR code**. In the app, tap **Scan QR code**. On the same phone, use **Copy device link** and paste it into **Device link** instead. The code is single use and expires after ten minutes. Generating another cancels the previous code.
4. Check the server address, tap **Add phone**, then **Connect**. Accept the system VPN prompt. Camera permission is only needed for scanning.
5. Grant the phone access in **Access Rules** as a machine or through its group. Open an authorized private URL in the phone browser. Include the service port when necessary.

Tap **Disconnect** to stop private access. Removal clears the local credential. Revoke the old peer in PortHub before replacing a phone. Use a new machine for a different device. Never reuse a desktop installer link or share a QR screenshot.

## Reconnect after restart

Open the side menu and turn on **Reconnect after restart** under **Settings**. Connect once and approve VPN access. After reboot, unlock the phone and wait for network access. Android starts the VPN service in the background. iOS uses VPN On Demand and decides when to reconnect. Neither platform needs the foreground app to open.

Tap **Disconnect** in PortHub to stay disconnected across restarts. The switch stays on for the next manual connection. Removing the network clears this preference. Force-stopping the Android app, removing VPN permission or restricting background launches can prevent automatic recovery.

## Serve virtual hosts on Android

Connect on trusted Wi-Fi. **Serve virtual hosts** is enabled by default in **Settings**. In Machines, open the phone’s **Virtual Host** tab after the next refresh. Add a fixed private IPv4 target on the same Wi-Fi subnet. Give other machines access to that virtual host and the required TCP or UDP ports in Access Rules. Use the virtual host’s own private DNS name from an authorized machine.

Up to four targets can run at once. Each uses a separate relay identity and sockets bound to the selected Wi-Fi network. The phone itself, broadcast addresses and off-subnet targets are excluded. The reachability check uses TCP port 443. A target that silently drops probes may appear offline. PortHub remembers this setting. Forwarding pauses when the VPN or eligible Wi-Fi goes away and resumes automatically when both are available. iOS can access authorized virtual hosts but cannot serve them in this release.

## Connection and storage

The app uses the existing private installer and bootstrap exchange over HTTPS. The server must advertise the same HTTPS origin as the installer. The mobile UI receives only public status fields and the peer identifier. Android stores the profile encrypted with an Android Keystore key in no-backup storage. The iOS app and packet tunnel share a device-only Keychain item.

The Rust core requests full snapshots, refreshes the lease and connects over the authenticated WebSocket relay. It applies the shared IPv4 policy engine, limits new flows to outbound grants and permits tracked replies. The VPN configures individual peer routes and a local DNS address, 192.0.2.53. It does not negotiate exit routes, advertise phone services or install a default route. VPN connectivity and permission to use a particular port are separate.

Android forwards ordinary UDP DNS to the underlying network resolver. iOS scopes DNS to the assigned suffixes. Managed private DNS, custom encrypted DNS in an app and other VPNs can interfere with name resolution. Try the private IP to distinguish DNS issues from access rules. Large workspaces requiring sparse-only negotiation, IPv6 private traffic, TCP DNS and exit-node selection are unsupported in this version.

## Build from the repository root

Use Flutter 3.50.3 with Dart 3.14.3 and the repository Rust toolchain. Build the native library again after changing Rust. Generated libraries stay out of Git.

```sh
cargo test --locked -p porthub-mobile
(cd mobile/app && flutter pub get --enforce-lockfile && flutter analyze && flutter test)
```

### Android

Use a Linux or macOS host, JDK 21, Android SDK with platform 36 and NDK 28.2.13676358. Set ANDROID_HOME and JAVA_HOME. Devices need Android 8 or newer and ARM64 or x86-64.

```sh
rustup target add aarch64-linux-android x86_64-linux-android
mobile/android-core.sh
cd mobile/app
flutter build apk --debug --target-platform android-arm64,android-x64
adb install -r build/app/outputs/flutter-apk/app-debug.apk
flutter build apk --release --target-platform android-arm64,android-x64 --split-per-abi
```

Debug builds are for local tests. Sign and verify the release APKs with the organization’s Android release key outside the checkout before distribution. Retain the same signing identity for updates. Distribute only the signed artifact and publish its SHA-256 digest.

Keep the latest signed APKs and `SHA256SUMS` on the `android` GitHub release. Client Setup uses the stable asset name `PortHub-arm64-v8a.apk`. Keep `PortHub-x86_64.apk` for emulators and record the source commit and version in the release notes.

### iPhone

Use a Mac with full Xcode, iOS SDK, CocoaPods and Flutter. The minimum deployment target is iOS 15.

```sh
mobile/ios-core.sh
cd mobile/app
flutter build ios --release --no-codesign
open ios/Runner.xcworkspace
```

For simulators, run `mobile/ios-core.sh iphonesimulator` from the repository root. Validate VPN behavior on a physical iPhone. Configure the same Apple development team for Runner and Tunnel. Provision `dev.porthub.mobile` and `dev.porthub.mobile.Tunnel` with Packet Tunnel Network Extension and shared Keychain access. If changing IDs, update the shared access group in both plists and Phone.entitlements too. Match the extension marketing version and build number to Flutter before archiving. Upload the signed archive to App Store Connect for TestFlight.

## Verification

- Rust tests exercise origin and peer validation, credential storage format, virtual aliases, private misses, allowed ports, denied flows and revocation.
- The server's private enrollment test uses isolated MongoDB and checks that the returned phone URL and native installer point to the same ticket. Concurrent redemption permits only one success.
- Flutter tests cover link validation, confirmation, connection state and opt-in controls. Both Android release APKs passed signature and alignment checks. An Android emulator upgraded from 0.1.1 to 0.1.2 and launched successfully. Physical Wi-Fi forwarding still needs verification. The Machines browser test exercises Android and iOS code issuance for fresh and verification-protected credentials.
- Android 15 x86-64 emulator testing used a temporary isolated build trusting a local test CA. With a disposable PortHub API and MongoDB, a phone used a private link, completed VPN consent, resolved a peer and received three ping replies via the real relay. A denied TCP connection sent no traffic to the test peer. A separate simulated gateway exercised virtual aliases, negative DNS, public connectivity, Wi-Fi changes, reconnect, disconnect and revocation. No lab trust roots are bundled.
- Before distribution, test production TLS, a real virtual host, physical camera scanning, background operation, sleep, Wi-Fi to cellular and back, revocation and removal on both platforms. Verify the private route table disappears on disconnect and that ordinary internet traffic keeps its original route.
