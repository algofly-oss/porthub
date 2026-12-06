# Terminal share recovery

Sharing settings offer an optional expiry duration. It is off by default. Updating
expiry keeps the same URL, password and connected participants. At the deadline,
guests are disconnected; the owner's SSH terminal continues. Month/year durations
mean 30/365 days, as shown in the dialog. Owner-only status returns the absolute
`expiresAt` time in milliseconds; PATCH with null removes the expiry.

Production Compose runs a private Redis service with AOF and `appendfsync always`.
It has no host port. Its named volume must be retained across deployments.
`PORTHUB_TERMINAL_REDIS_URL` enables recovery; installations without it retain
memory-only sharing. Run one API writer per Redis namespace. Luna and URM2 use
separate Redis instances.

Grant records, passwords and remembered browser tokens are encrypted using
AES-256-GCM with a separate key derived from the persistent forwarding master seed.
Redis keys contain a SHA-256 digest of the capability, not its URL. Preserve both
the master seed and Redis volume when moving an installation. No public endpoint
lists shared links.

After an interrupted SSH connection or gateway restart, opening the same share
revalidates the owner's login and the saved host authorization before connecting.
The original workspace ID selects the existing tmux resume namespace. A surviving
tracked tmux session can be attached again; a plain shell process and unsaved shell
state cannot survive loss of the SSH connection. Old participant tokens are not
reused: clients rejoin, using their remembered browser token if password-protected.
Guests reconnect automatically after transport failures without replaying input.

Expiry uses absolute deadlines, including Redis expiry for records and indexes.
Explicit revocation or terminal closure removes the recovery record. An hourly
sweep removes records whose account session or host authorization is no longer
valid. Expiry/revocation cancels guest uploads through the existing upload cleanup
path. Uploaded completed files remain in the destination directory; temporary
image attachments retain their existing temporary-directory cleanup policy.

## Repeatable sudo actions

On an active writable link, the owner can switch on **Allow sudo requests**. The
share manifest then advertises `runWithSudo`. Joined guests POST
`{"action":"list"}` with their participant bearer, then POST an action name to
receive `exitCode`, `stdout`, `stderr` and `truncated`. Requests time out after
25 seconds. Check the host before repeating an action whose response was lost.

On the SSH host, install each custom action as a root-owned executable under
`/etc/porthub/sudo-actions/` and permit that exact executable with no arguments
in the SSH account’s passwordless sudo policy. Both directories and the executable
must allow writes only by root. Use names such as `check-service`. The built-in
`identity` runs `/usr/bin/id -u` if permitted. Turning off the switch blocks
future requests. A command that has already started may finish on the host.

## Upgrading a memory-only gateway

Start the private Redis service first. Before stopping the old gateway, run the
new binary in the old container's environment:

```
PORTHUB_TERMINAL_REDIS_URL=redis://terminal-state:6379/0 \
  porthub-api --migrate-terminal-shares /run/porthub-api/api.sock
```

This operator-only command reads the old owner's sharing API and verifies encrypted
recovery records in Redis. It prints a count, never links or passwords. Do not
restart the old gateway if migration fails. Keep the existing master seed.

Existing URLs, permissions and passwords are preserved. The old gateway has no
export for remembered guest tokens, so existing guests may need to enter the
password once after this upgrade. Later restarts retain remembered access.
