# SSH access to an enrolled machine

Connect with your SSH client to the machine’s private PortHub address, or forward TCP port 22 through PortHub and connect to the mapped address and port. The machine’s SSH server authenticates the connection.

PortHub retired the legacy agent shell and its invitations. The current registered terminal connects to the destination’s SSH server and authenticates with the saved host profile.

## Sharing a registered SSH terminal

The **Terminals** tab opens an SSH connection using a saved host profile. In an open terminal, click its terminal icon to share that session. Anyone holding the link can join without a PortHub account or CLI agent. **Allow control** is on by default so guests can type into the same shell as the owner; turn it off for a view-only link. All participants see the same terminal output. Hidden password input remains hidden. The compact count opens a list of guests with self-reported display names.

Open the link in a browser for the guest terminal. A plain `curl` request to the same URL returns the current permission and complete protocol instructions immediately; `Accept: application/json` or `?format=json` also select this response. An AI agent only needs the link. Join with a display name and keep the returned participant token private. Pass it as a bearer token when reading output, sending input, or leaving.

For output, start at cursor zero, decode the base64 data, and continue from `nextCursor`. If `truncated` is true, earlier bytes have expired from the replay buffer. A full-control HTTP participant starts input at the sequence returned by the join response. Retry an interrupted input with the same sequence and payload to avoid sending its keystrokes twice.

Each terminal has one active link. Reopening sharing returns that link; revoking it disconnects guests while the owner's session continues. Creating a replacement or changing permission rotates its URL. Closing the SSH session or restarting the gateway ends sharing; an old link never attaches guests to a replacement shell. HTTP agents maintain presence by polling at least every 20 seconds, and browser heartbeats remove disconnected guests automatically.
