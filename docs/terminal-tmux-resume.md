# Resuming tmux in SSH terminals

Saved SSH hosts have a **Resume last tmux session** preference, enabled by
default. It requires tmux 3.4 or newer on the destination. Unsupported hosts
retain their ordinary SSH shell. No PortHub agent or additional container is
required on the destination.

Each terminal pane has its own persistent workspace UUID. Recovery is scoped
to the account, saved host, workspace, and preference generation. Two panes
connected to the same machine can therefore resume different tmux sessions.
Saving only this preference does not revoke an existing SSH connection.

The gateway supplies a private shell integration under the SSH user's
`~/.porthub-tmux` directory. Bash imports a process-local function; zsh uses a
temporary startup shim that preserves the user's normal startup files. The
integration does not edit shell or tmux configuration files. Explicit binary
paths or user-defined functions that bypass the integration are not tracked.

Interactive tmux attachment records the client terminal, socket, server
identity, and session ID/creation time. Scoped tmux hooks update this record
when the client changes sessions; session renaming does not change its ID.
PortHub does not infer state from terminal output or poll tmux continuously.
Its hook entries are removed when the client detaches, preserving user hooks.

After a lost SSH connection, recovery validates the saved identity and attaches
to that existing session without detaching other clients. It does not create
a tmux session automatically. A normal detach or session exit clears the
record. A destroyed/replaced tmux server or session falls back to an ordinary
shell. Turning the preference off and back on changes the recovery namespace,
so old state cannot be revived by re-enabling it.

This integration applies to newly opened or reconnected SSH shells. Terminal
tabs already lost before workspace recovery was installed cannot be recovered
from their old session IDs alone.

## Verification

- `scripts/test_ssh_tmux_resume.py` exercises the actual remote scripts with
  tmux and PTYs: login PATH changes, custom sockets, switches, renames,
  connection loss, recovery, deliberate detach, and session destruction.
- Registered SSH API tests cover owner isolation, workspace idempotency,
  preference generation changes, and updates that preserve live sessions.
- Browser tests cover default/legacy preferences, preference-only PATCH saves,
  independent workspace identities, and desktop/phone layouts.
- Real OpenSSH tests passed on Linux with tmux 3.4 and macOS with Homebrew tmux
  3.7c. Two simultaneous workspaces resumed their distinct sessions after both
  SSH connections were dropped; detaching one did not affect the other.

The terminal tab context menu checks the workspace record and the matching live
tmux client over the existing SSH connection when opened. It shows tmux actions
only for a confirmed attachment; detached sessions, stale recovery records, and
unsupported shells do not show the submenu. This check does not poll in the
background or write commands into the terminal.
