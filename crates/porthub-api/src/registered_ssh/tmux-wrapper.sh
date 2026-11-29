#!/bin/sh
# The tmux server calls this branch only on an actual attachment or session switch.
if [ "${PH_TMUX_RECORD:-}" = 1 ]; then
    [ "$#" = 7 ] || exit 0
    directory=${0%/*}
    case "$1:$3:$4:$6" in *[!0-9:]*|:*|*::*) exit 0 ;; esac
    case "$2" in /dev/*) ;; *) exit 0 ;; esac
    case "$5" in '$'*) case ${5#?} in ''|*[!0-9]*) exit 0 ;; esac ;; *) exit 0 ;; esac
    case "$7" in /*) ;; *) exit 0 ;; esac
    case "$2$7" in *'|'*|*'
'*) exit 0 ;; esac
    trap 'rm -f "$directory/state.$$.tmp"' EXIT
    umask 077
    printf '%s|%s|%s|%s|%s|%s\n' "$2" "$3" "$4" "$5" "$6" "$7" >"$directory/state.$$.tmp" &&
        mv -f "$directory/state.$$.tmp" "$directory/state" &&
        : >"$directory/observed.$1"
    exit 0
fi

if [ -n "${TMUX:-}" ] || [ ! -t 0 ] || [ "$(tty 2>/dev/null)" != "$PH_TMUX_TTY" ]; then
    exec "$PH_TMUX_BIN" "$@"
fi

# Only extend interactive attach/new commands. Preserve the real CLI's output,
# exit status and server lifetime for probes, scripts and detached sessions.
attachment() (
    OPTIND=1
    while getopts ':2CDf:lL:NqS:T:uVv' flag; do
        case "$flag" in C|D|N|V|':'|'?') exit 1 ;; esac
    done
    shift "$((OPTIND - 1))"
    [ "$#" -gt 0 ] || exit 2
    case "$1" in
        a|at|att|atta|attac|attach|attach-session) exit 0 ;;
        new|new-s|new-se|new-ses|new-sess|new-sessi|new-sessio|new-session)
            shift
            OPTIND=1
            # Flag arguments (for example, the session name following -s) may contain "d".
            while getopts ':AdDEPXc:e:f:F:n:s:t:x:y:' flag; do
                case "$flag" in d|D|P|X|':'|'?') exit 1 ;; esac
            done
            exit 0 ;;
        *) exit 1 ;;
    esac
)
attachment "$@"
case $? in
    0) ;;
    2) set -- "$@" new-session ;;
    *) exec "$PH_TMUX_BIN" "$@" ;;
esac

# A private, per-connection entry in each hook array preserves existing user
# hooks. The tmux server expands q: format values into single shell arguments.
# Its own client PID binds both hooks to this PTY's attached client.
run=${PH_TMUX_RUN##*/}
tag=${run#run.}
case $tag in ''|*[!A-Za-z0-9]*) exec "$PH_TMUX_BIN" "$@" ;; esac
key="@porthub_${tag}_$$"
slot=$(printf '%s' "$key" | cksum)
slot=$(( ${slot%% *} % 1000000000 + 1000000000 ))
changed="client-session-changed[$slot]"
detached="client-detached[$slot]"
capture="PH_TMUX_RECORD=1 #{q:$key} $$ #{q:client_tty} #{pid} #{start_time} #{q:session_id} #{session_created} #{q:socket_path}"
guard="#{==:#{client_pid},#{${key}_client}}"
change="if-shell -F '$guard' { run-shell '$capture' }"
cleanup="if-shell -F '#{==:#{hook_client},${PH_TMUX_TTY}}' { set-hook -gu '$changed' ; set-hook -gu '$detached' ; set-option -gu '${key}_client' ; set-option -gu '$key' }"

# The extra commands run in the original tmux command queue, where -S, -L,
# TMUX_TMPDIR and the initial session are already resolved by tmux itself.
trap 'rm -f "$PH_TMUX_RUN/observed.$$"; exit 129' HUP TERM
"$PH_TMUX_BIN" "$@" ';' set-option -g "$key" "$PH_TMUX_RUN/tmux" \
    ';' set-option -gF "${key}_client" '#{client_pid}' \
    ';' if-shell -F "#{||:#{!=:#{${changed}},},#{!=:#{${detached}},}}" \
        "set-option -gu '$key' ; set-option -gu '${key}_client'" \
        "set-hook -g '$changed' { $change } ; set-hook -g '$detached' { $cleanup } ; run-shell '$capture'"
status=$?
if [ "$status" = 0 ] && { [ -f "$PH_TMUX_RUN/observed.$$" ] || [ "${PH_TMUX_REATTACH:-}" = 1 ]; }; then
    rm -f "$PH_TMUX_RUN/state"
fi
rm -f "$PH_TMUX_RUN/observed.$$"
exit "$status"
