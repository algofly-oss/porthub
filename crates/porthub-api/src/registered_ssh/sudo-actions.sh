# No arguments or stdin are forwarded to the action. The host's sudo policy
# authorizes the exact executable independently for this SSH account.
set -eu
export PATH=/usr/bin:/bin
dir=/etc/porthub/sudo-actions
trusted() {
    [ -n "$(find "$1" -prune -type "$2" -user root ! -perm -020 ! -perm -002 -print 2>/dev/null)" ]
}
case "$1" in
    identity) exec /usr/bin/sudo -n -k -- /usr/bin/id -u ;;
    list)
        printf '%s\n' identity
        if trusted /etc/porthub d && trusted "$dir" d; then
            for file in "$dir"/*; do
                name=${file##*/}
                case "$name" in list|identity|[!a-z]*|*[!a-z0-9-]*) continue ;; esac
                if [ "${#name}" -le 64 ] && trusted "$file" f && [ -x "$file" ]; then
                    printf '%s\n' "$name"
                fi
            done
        fi ;;
    *)
        file=$dir/$1
        if trusted /etc/porthub d && trusted "$dir" d && trusted "$file" f && [ -x "$file" ]; then
            exec /usr/bin/sudo -n -k -- "$file"
        fi
        echo 'Unknown or unavailable host action.' >&2
        exit 126 ;;
esac
