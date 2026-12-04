# Terminal workspaces follow your account

PortHub stores open terminal references, tab order, split layouts, selected tabs,
custom names and host recency in the account's MongoDB user document. Terminal
references use stable workspace IDs so reconnecting can resume the correct tmux
session. The saved workspace survives gateway restarts; an ordinary shell process
still cannot survive loss of its SSH connection.

Authenticated clients read and update `/api/auth/ui-state/terminals`. Writes use a
revision precondition; stale writes receive HTTP 409. The browser merges its own
changes into the latest revision and retries. Independent new tabs and names are
retained, and closing a tab wins over stale edits to that tab. Open visible clients
check for updates every three seconds, and also when coming online or returning
to the window. Failed saves remain in memory and show a retry notice.

Old browser workspace copies are removed when the account workspace loads. They
are not imported or used for recovery. There are no localStorage writes. Keyboard preferences and the color scheme also follow the account; the
sidebar preference already uses account storage. Anonymous guest access tokens
remain in sessionStorage so refreshing a password-protected share does not ask
for the password again. Demo and anonymous visitor state are not account data.

The state is scoped to one PortHub deployment and account. SSH credentials remain
in the encrypted host vault; neither passwords nor terminal output are included
in the workspace state. Deleting the account removes its workspace with its user
document. State is limited to 256 KiB and 512 terminal references/groups.

Mobile terminal swipes scroll local history or send wheel reports to mouse-aware
applications. When tmux mouse mode is off, an authenticated, rate-limited request
scrolls the specific attached tmux pane through a separate SSH channel. It does
not type commands into the shell or change global tmux options. View-only guests
can scroll their local history but cannot change shared tmux state.
