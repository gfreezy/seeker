#!/usr/bin/env bash
# Run the compiled test in a private router namespace with a second namespace for the client.
set -euo pipefail
binary=$(cargo test --locked -p seeker --bin seeker --features integration-tests --no-run --message-format=json |
    python3 -c 'import json,sys
for line in sys.stdin:
    obj=json.loads(line)
    if obj.get("executable") and obj["target"]["name"]=="seeker":
        print(obj["executable"])')
test -x "$binary"

sudo unshare --net --mount --propagation private bash -seu -- "$binary" <<'NETNS'
mount -t tmpfs tmpfs /run
ip link set lo up
ip netns add client
trap 'ip netns del client' EXIT
ip link add router0 type veth peer name client0 netns client
ip link set router0 up
ip addr add 192.0.2.1/24 dev router0
ip -6 addr add 2001:db8::1/64 dev router0 nodad
ip -n client link set lo up
ip -n client link set client0 up
ip -n client addr add 192.0.2.2/24 dev client0
ip -n client -6 addr add 2001:db8::2/64 dev client0 nodad
ip -n client route add 198.18.0.0/15 via 192.0.2.1
ip -n client -6 route add fd00:1234::/96 via 2001:db8::1
test_name=proxy_client::dual_stack_tests::redir_original_destination
"$1" --ignored --list --exact "$test_name" | grep -Fx "$test_name: test"
SEEKER_REDIR_NETNS=isolated "$1" --ignored --exact "$test_name"
NETNS
