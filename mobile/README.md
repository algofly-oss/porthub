# PortHub for Android and iOS

The mobile client will let apps on an enrolled phone reach private PortHub services. A user should be able to connect once and open a permitted service by its private name in their usual browser.

## First connection

1. Open a single-use enrollment link or scan its QR code. Confirm the server and workspace before joining.
2. Tap **Connect** and accept the system VPN prompt. Request camera access only when scanning.
3. Show **Connected** once the phone has a current policy, private routes and a working resolver. Keep the workspace name and **Disconnect** on the same screen.

Returning users should see one large connection control and the current state. Keep network details, device removal and diagnostics in settings. During a network change show **Reconnecting** and recover automatically. If enrollment has been revoked, stop reconnecting and offer to enroll again.

## Implementation boundaries

- Share the Rust policy and transport logic from `crates/porthub-network` and `crates/porthub-mesh`. Keep platform VPN lifecycle, secure storage and user consent in the native clients.
- On Android, use VpnService. On iOS, use a Network Extension packet tunnel provider. Scope routes to the workspace and use the configured private DNS suffix.
- Enroll each phone independently. Keep device credentials out of logs, backups, shared URLs and source control. Enforce the same access rules as desktop clients.

## Acceptance checks

Test with a permitted service, a denied service and a virtual host. Verify private names resolve only through the workspace resolver. Check that ordinary internet traffic keeps its normal route. Switch between Wi-Fi and cellular, lock and unlock the phone, revoke access, and disconnect. Verify stale routes and DNS settings are removed and revoked sessions cannot reconnect.
