#!/bin/bash
# Run under sudo unshare -n with the compiled porthub-agent lib test binary.
set -euo pipefail
bin=$(realpath "$1")
test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
ip link set lo up
unshare -n sleep 90 & gateway=$!
unshare -n sleep 90 & target=$!
signal_dir=$(mktemp -d)
mkfifo "$signal_dir/revoke"
listener=
trap 'test -z "$listener" || kill "$listener" 2>/dev/null || :; kill "$target" "$gateway" 2>/dev/null || :; rm -f "$signal_dir/revoke"; rmdir "$signal_dir"' EXIT
for child in "$gateway" "$target"; do
 for step in $(seq 1 100); do [ "$(readlink /proc/self/ns/net)" != "$(readlink "/proc/$child/ns/net")" ] && break; sleep .02; done
done
ip link add eth-lan type veth peer name ingress
ip link set ingress netns "$gateway"
ip addr add 10.65.8.82/24 dev eth-lan
ip link set eth-lan up
gw=(nsenter -t "$gateway" -n)
dst=(nsenter -t "$target" -n)
"${gw[@]}" ip addr add 10.65.8.1/24 dev ingress
"${gw[@]}" ip link set ingress up
"${gw[@]}" ip link add egress type veth peer name eth-child
"${gw[@]}" ip link set eth-child netns "$target"
"${gw[@]}" ip addr add 10.66.185.1/24 dev egress
"${gw[@]}" ip link set egress up
"${gw[@]}" sysctl -qw net.ipv4.ip_forward=1
"${dst[@]}" ip addr add 10.66.185.22/24 dev eth-child
"${dst[@]}" ip link set eth-child up
"${dst[@]}" ip route add 10.65.8.0/24 via 10.66.185.1
"${dst[@]}" python3 -c 'import socket,sys;s=socket.socket();s.bind(("10.66.185.22",2222));s.listen();c,_=s.accept();c.sendall(b"SSH-2.0-fixture\r\n");c.recv(1);open(sys.argv[1],"w").write("revoke\n");c.close()' "$signal_dir/revoke" & listener=$!
ip route add default via 10.65.8.1
PORTHUB_TEST_PRIVATE_ROUTE=deny "$bin" provider_reaches_only_the_explicit_private_path --ignored
ip route add 10.66.185.0/24 via 10.65.8.1
( read -r _ <"$signal_dir/revoke"; ip route del 10.66.185.0/24 via 10.65.8.1 ) &
"$bin" provider_reaches_only_the_explicit_private_path --ignored
wait "$listener"; listener=
