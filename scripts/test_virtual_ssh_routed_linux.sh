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
ip addr add 192.168.71.2/24 dev eth-lan
ip link set eth-lan up
gw=(nsenter -t "$gateway" -n)
dst=(nsenter -t "$target" -n)
"${gw[@]}" ip addr add 192.168.71.1/24 dev ingress
"${gw[@]}" ip link set ingress up
"${gw[@]}" ip link add egress type veth peer name eth-child
"${gw[@]}" ip link set eth-child netns "$target"
"${gw[@]}" ip addr add 192.168.72.1/24 dev egress
"${gw[@]}" ip link set egress up
"${gw[@]}" sysctl -qw net.ipv4.ip_forward=1
"${dst[@]}" ip addr add 192.168.72.2/24 dev eth-child
"${dst[@]}" ip link set eth-child up
"${dst[@]}" ip route add 192.168.71.0/24 via 192.168.72.1
"${dst[@]}" python3 -c 'import socket,sys;s=socket.socket();s.bind(("192.168.72.2",2222));s.listen();c,_=s.accept();c.sendall(b"SSH-2.0-fixture\r\n");c.recv(1);open(sys.argv[1],"w").write("revoke\n");c.close()' "$signal_dir/revoke" & listener=$!
ip route add default via 192.168.71.1
PORTHUB_TEST_PRIVATE_ROUTE=deny "$bin" provider_reaches_only_the_explicit_private_path --ignored
ip route add 192.168.72.0/24 via 192.168.71.1
( read -r _ <"$signal_dir/revoke"; ip route del 192.168.72.0/24 via 192.168.71.1 ) &
"$bin" provider_reaches_only_the_explicit_private_path --ignored
wait "$listener"; listener=

# Exercise normal assigned-host TCP and UDP sockets over the same provider route.
"${dst[@]}" python3 - "$signal_dir/revoke" <<'PYTHON' &
import socket, sys
with socket.socket() as web, socket.socket(type=socket.SOCK_DGRAM) as udp:
    addr = ("192.168.72.2", 8080)
    web.bind(addr)
    web.listen()
    udp.bind(addr)
    with web.accept()[0] as conn:
        request = conn.makefile("rb")
        assert request.readline() == b"GET / HTTP/1.0\r\n"
        assert request.readline() == b"\r\n"
        conn.sendall(b"HTTP/1.0 200 OK\r\n\r\n")
        data, peer = udp.recvfrom(8)
        assert data == b"ping"
        udp.sendto(b"pong", peer)
        assert request.read(1) == b"!"
        with open(sys.argv[1], "w") as signal:
            signal.write("revoke\n")
PYTHON
listener=$!
filter=assigned_virtual_host_uses_tcp_and_udp_until_route_withdrawal
PORTHUB_TEST_PRIVATE_ROUTE=deny "$bin" "$filter" --ignored
ip route add 192.168.72.0/24 via 192.168.71.1
( read -r _ <"$signal_dir/revoke"; ip route del 192.168.72.0/24 via 192.168.71.1 ) &
timeout 10 "$bin" "$filter" --ignored
wait "$listener"; listener=
