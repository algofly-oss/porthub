# Read the existing workspace record without entering commands in the user's PTY.
# A retained reconnect record alone does not imply an attached client.
directory="$HOME/.porthub-tmux/PH_NAMESPACE"
[ ! -L "$directory" ] && [ ! -L "$directory/current" ] || exit 0
IFS= read -r run <"$directory/current" 2>/dev/null || exit 0
case $run in run.????????) ;; *) exit 0 ;; esac
case $run in *[!A-Za-z0-9.]*) exit 0 ;; esac
[ ! -L "$directory/$run" ] && [ ! -L "$directory/$run/state" ] || exit 0
IFS='|' read -r tty pid start session created socket <"$directory/$run/state" 2>/dev/null || exit 0
case $tty in /dev/*) ;; *) exit 0 ;; esac
case $pid:$start:$created in *[!0-9:]*|:*|*::*) exit 0 ;; esac
case $session in '$'*) case ${session#?} in ''|*[!0-9]*) exit 0 ;; esac ;; *) exit 0 ;; esac
[ -S "$socket" ] || exit 0
binary=$(command -v tmux)
if [ -z "$binary" ]; then
    for candidate in /opt/homebrew/bin/tmux /usr/local/bin/tmux; do
        if [ -x "$candidate" ]; then binary=$candidate; break; fi
    done
fi
[ -n "$binary" ] || exit 0
expected="$tty|$pid|$start|$session|$created"
"$binary" -S "$socket" list-clients -F '#{client_tty}|#{pid}|#{start_time}|#{session_id}|#{session_created}' 2>/dev/null |
    while IFS= read -r client; do
        if [ "$client" = "$expected" ]; then printf 'active\n'; break; fi
    done
