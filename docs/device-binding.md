# Agent device binding

## Rollout

Deploy the matching API and UI before publishing the new native agent. Keep all API replicas on the same version and shared MongoDB database. Preserve request paths, queries, credential headers, WebSocket upgrade keys and the X-PortHub-Device-Proof header through any reverse proxy. Keep clocks synchronized within two minutes.

In **Machines → Client Setup**, run a fresh owner-issued installation command on the intended machine. Use the normal service installation. Verify that the device shows a registered key and comes online. Protect the installation link until it expires. Whoever redeems it first with a signed installation can bind a fresh registration.

Existing machines remain compatible until enrolled. A binary update alone does not bind an existing registration. Token-based legacy installers, standalone private-peer setup and `--no-service` do not establish a binding. For credentials previously copied into another VM, rotate the machine token and use a new owner command on the intended machine. Do not include PortHub state or profiles in golden images.

## What is checked

The agent creates a private 32-byte seed in `device-seed-v1` within its native service state directory. It derives a signing key locally for that installation scope. Linux includes permanent physical wired MAC addresses in sorted order, the system machine ID and the DMI UUID when readable. Wi-Fi, tunnels, bridges and randomized addresses are excluded. With no eligible NIC, Linux uses the available system identifiers. macOS uses the platform UUID. Windows uses MachineGuid.

The server stores the public key. A bound machine needs its normal credentials and a fresh Ed25519 signature for agent registration, control sync, configuration and supported agent sockets. The proof covers the method, request target, body or GET credential headers, timestamp and random nonce. MongoDB rejects reused nonces. Mapped ports receive a separate secret through authenticated configuration. Treat cached tunnel configuration, private peer credentials and service state as secrets too.

This is software binding. A copied token alone cannot sign sync requests. An attacker who controls the source machine or copies the seed and reproduces the original identifiers may still impersonate it. The mechanism provides no hardware attestation. Other channels such as artifact downloads and private relay traffic keep their own authentication.

## Recovery

A failed verification appears in Client Setup. Check clock skew, service account, network hardware changes, missing state and cloned instances. The first recorded failure remains visible for investigation. A failed proof alone does not replace the key.

For a legitimate replacement, verify your identity in Client Setup and select **Replace device**. This disconnects the existing agent, rotates its token and tunnel secret, and invalidates its private peer credentials. Run the new command only on the intended replacement. Re-enroll private networking if needed. While replacement is pending, unsigned enrollment remains disabled. Ordinary token refresh retains the registered key.

Avoid rolling back to an API that ignores device bindings. Older agents cannot authenticate a bound registration.

## Exclusive agent sessions

The native agent identifies its current OS boot automatically. Linux uses the kernel boot UUID, macOS uses the boot session UUID and Windows stores a random UUID in a volatile registry key. Only a digest travels on the wire. When the system boot ID is unavailable, the agent uses a process-local random value. A service restart in that fallback mode may have to wait for the previous lease to expire.

The gateway stores the session and expiry in the same atomic update as the normal machine heartbeat. A 30-second default heartbeat renews a two-minute lease. No session journal or periodic agent disk writes are needed. A competing session receives HTTP 423 and retries automatically. A rejected heartbeat cannot replace the active hostname, address or expiry. On the same boot, upgrades and reconnects reuse the session. After a reboot or crash with a changed session ID, the agent may need to wait up to two minutes plus retry time. Existing traffic still depends on the underlying connection surviving the restart.

Updated agents claim a lease even before device binding. Only bound agents provide cryptographic proof of that session. Older token-only clients cannot distinguish identical copies from each other. A full live-memory clone that preserves the key and boot identifier may appear to be the same session. After lease expiry the first valid session to reconnect wins. This mechanism does not establish which copy is original.
