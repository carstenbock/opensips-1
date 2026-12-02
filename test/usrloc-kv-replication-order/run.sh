#!/bin/bash
# Behaviour test for helm KI-382: the record keys a script sets with
# ul_add_key() after save() must reach the other nodes of a usrloc
# full-sharing cluster, all of them. Each ul_add_key() replicates the record
# K/V store as a contact update of its own; the receiving node may process
# these updates in another order than they were sent. OpenSIPS 0.2.4 and
# older then kept an older store: a node was left without the last keys
# (on the S-CSCF: without auth_ts, so a refresh REGISTER that reached this
# node was challenged, or without reginfo_identities).
#
# Two nodes; register.py sends REGISTERs for many users to node 1, whose
# script saves the contact and sets five keys. Then every record on node 2
# must have all five keys.
#
#   test/usrloc-kv-replication-order/run.sh [image]   (default: the image of ../../VERSION)
#
# MODULES=<dir> mounts the usrloc.so found in <dir> over the image's, to
# test a locally built module. USERS=<n> (default 2000).
set -euo pipefail
dir=$(cd "$(dirname "$0")" && pwd)
image=${1:-harbor.volte.io/cnaas/opensips:$(cat "$dir/../../VERSION")}
users=${USERS:-2000}
net=opensips-kv-order-net
work=$(mktemp -d)
moddir=/usr/lib/x86_64-linux-gnu/opensips/modules
cleanup_docker() {
    docker rm -f kv-order-1 kv-order-2 >/dev/null 2>&1 || true
    docker network rm "$net" >/dev/null 2>&1 || true
}
trap 'cleanup_docker; rm -rf "$work"' EXIT
cleanup_docker
docker network create --subnet 172.30.98.0/24 "$net" >/dev/null

mounts=()
if [ -n "${MODULES:-}" ] && [ -f "$MODULES/usrloc.so" ]; then
    mounts+=(-v "$MODULES/usrloc.so:$moddir/usrloc.so:ro")
fi

# node <id> <ip> <peer id> <peer ip>
node() {
    sed -e "s/MY_ID/$1/; s/MY_IP/$2/g; s/PEER_ID/$3/; s/PEER_IP/$4/" \
        "$dir/node.cfg" > "$work/node$1.cfg"
    docker run -d --name "kv-order-$1" --network "$net" --ip "$2" \
        --entrypoint opensips "${mounts[@]}" \
        -v "$work/node$1.cfg:/etc/opensips/opensips.cfg:ro" "$image" \
        -F -f /etc/opensips/opensips.cfg >/dev/null
}

mi() { docker exec "kv-order-$1" opensips-cli -x mi "${@:2}" 2>/dev/null; }

link_state() {
    mi "$1" clusterer_list | python3 -c 'import json,sys
d=json.load(sys.stdin)
print(d["Clusters"][0]["Nodes"][0]["link_state"])' 2>/dev/null || echo "?"
}

node 1 172.30.98.11 2 172.30.98.12
node 2 172.30.98.12 1 172.30.98.11
for i in $(seq 1 30); do
    [ "$(link_state 1)" = Up ] && [ "$(link_state 2)" = Up ] && break
    sleep 1
done
[ "$(link_state 1)" = Up ] || { echo "FAIL link never came Up"; exit 1; }

python3 -I -u "$dir/register.py" 172.30.98.11 "$users"
sleep 3     # replication is asynchronous

rc=0
for n in 1 2; do
    mi "$n" ul_dump > "$work/dump$n.json"
    python3 -I - "$work/dump$n.json" "$n" "$users" <<'PY' || rc=1
import json, sys
dump, node, users = json.load(open(sys.argv[1])), sys.argv[2], int(sys.argv[3])
want = {"k1": "one", "k2": "two", "k3": "three", "k4": "four", "k5": "five"}
aors = [a for dom in dump["Domains"] for a in dom.get("AORs", [])]
bad = []
for a in aors:
    kv = a.get("KV-Store") or {}
    if isinstance(kv, str):
        kv = json.loads(kv)
    if any(kv.get(k) != v for k, v in want.items()):
        bad.append((a["AOR"], sorted(k for k in want if k not in kv)))
ok = len(aors) == users and not bad
print("%s node %s: %d records, %d without all five keys%s" % (
    "ok  " if ok else "FAIL", node, len(aors), len(bad),
    "" if not bad else ", e.g. %s misses %s" % bad[0]))
sys.exit(0 if ok else 1)
PY
done
if [ "$rc" != 0 ]; then
    docker logs kv-order-2 2>&1 | grep -iE "error|crit" | tail -5
fi
exit "$rc"
