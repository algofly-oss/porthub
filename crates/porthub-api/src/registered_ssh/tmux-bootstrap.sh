# The caller provides a fixed alphanumeric namespace and a trusted script literal.
original_shell=${SHELL:-/bin/sh}
original_mask=$(umask)
plain() { umask "$original_mask"; exec "$original_shell" -l; }
umask 077
PH_TMUX_BIN=$(command -v tmux)
if [ -z "$PH_TMUX_BIN" ]; then
    for candidate in /opt/homebrew/bin/tmux /usr/local/bin/tmux; do
        if [ -x "$candidate" ]; then PH_TMUX_BIN=$candidate; break; fi
    done
fi
case $PH_TMUX_BIN in /*) ;; *) plain ;; esac
PH_TMUX_TTY=$(tty) || plain
case $HOME in /*) ;; *) plain ;; esac
base="$HOME/.porthub-tmux"
directory="$base/PH_NAMESPACE"
for path in "$base" "$directory"; do
    [ -d "$path" ] || mkdir -m 700 "$path" 2>/dev/null || [ -d "$path" ] || plain
    [ ! -L "$path" ] && [ -n "$(find "$path" -prune -type d -user "$(id -u)" -perm 0700 -print 2>/dev/null)" ] || plain
done
PH_TMUX_RUN=$(mktemp -d "$directory/run.XXXXXXXX") || plain
printf '%s\n' "$$" >"$PH_TMUX_RUN/pid"
old=
if [ ! -L "$directory/current" ] && [ -f "$directory/current" ]; then IFS= read -r old <"$directory/current"; fi
cat >"$PH_TMUX_RUN/tmux" <<'PORTHUB_PRIVATE_TMUX_WRAPPER'
PH_WRAPPER
PORTHUB_PRIVATE_TMUX_WRAPPER
chmod 700 "$PH_TMUX_RUN/tmux" || plain
export PH_TMUX_BIN PH_TMUX_TTY PH_TMUX_RUN
export PATH="$PH_TMUX_RUN:$PATH"
case $old in
    run.????????)
        case $old in *[!A-Za-z0-9.]* ) old= ;; esac
    ;;
    *) old= ;;
esac
if [ -n "$old" ] && [ ! -L "$directory/$old" ] && [ ! -L "$directory/$old/state" ] && [ -f "$directory/$old/state" ]; then
    cp "$directory/$old/state" "$PH_TMUX_RUN/state" || plain
fi
printf '%s\n' "${PH_TMUX_RUN##*/}" >"$PH_TMUX_RUN/current" &&
    mv -f "$PH_TMUX_RUN/current" "$directory/current" || plain
if [ -f "$PH_TMUX_RUN/state" ]; then
    IFS='|' read -r prevtty pid start session created socket <"$PH_TMUX_RUN/state"
    case $session in '$'*) case ${session#?} in ""|*[!0-9]*) session= ;; esac ;; *) session= ;; esac
    if [ -n "$session" ] && [ -S "$socket" ]; then
        identity=$("$PH_TMUX_BIN" -S "$socket" display-message -p -t "$session" '#{pid}|#{start_time}|#{session_id}|#{session_created}' 2>/dev/null)
        if [ "$identity" = "$pid|$start|$session|$created" ]; then
            PH_TMUX_REATTACH=1 "$PH_TMUX_RUN/tmux" -S "$socket" attach-session -t "$session"
        fi
    fi
    rm -f "$PH_TMUX_RUN/state"
fi
# A disconnected login can still be running while another connection recovers.
# Keep its PATH executable alive until its original process exits.
for previous in "$directory"/run.????????; do
    [ "$previous" != "$PH_TMUX_RUN" ] && [ -d "$previous" ] && [ ! -L "$previous" ] || continue
    IFS= read -r previous_pid <"$previous/pid" 2>/dev/null || continue
    case $previous_pid in ""|*[!0-9]*) continue ;; esac
    kill -0 "$previous_pid" 2>/dev/null && continue
    rm -f "$previous/tmux" "$previous/state" "$previous/pid" "$previous/.zshenv"
    rm -f "$previous"/observed.[0-9]* "$previous"/state.[0-9]*.tmp
    rmdir "$previous" 2>/dev/null || :
done
umask "$original_mask"
case ${original_shell##*/} in
    bash)
        exec "$original_shell" -c 'tmux() { "$PH_TMUX_RUN/tmux" "$@"; }; export -f tmux; exec "$SHELL" -l'
        ;;
    zsh)
        cat >"$PH_TMUX_RUN/.zshenv" <<'PORTHUB_PRIVATE_ZSHENV'
if [[ -n ${PH_TMUX_ZDOTDIR_SET:-} ]]; then
    export ZDOTDIR="$PH_TMUX_ZDOTDIR"
else
    unset ZDOTDIR
fi
unset PH_TMUX_ZDOTDIR PH_TMUX_ZDOTDIR_SET
if [[ -r "${ZDOTDIR:-$HOME}/.zshenv" ]]; then source "${ZDOTDIR:-$HOME}/.zshenv"; fi
function tmux { "$PH_TMUX_RUN/tmux" "$@"; }
PORTHUB_PRIVATE_ZSHENV
        PH_TMUX_ZDOTDIR_SET=${ZDOTDIR+x} PH_TMUX_ZDOTDIR=${ZDOTDIR:-} ZDOTDIR="$PH_TMUX_RUN" exec "$original_shell" -l
        ;;
    *) exec "$original_shell" -l ;;
esac
