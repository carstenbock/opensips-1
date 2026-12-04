#!/bin/bash
# Behaviour test for helm KI-400: a UE that deregisters and registers again
# within the usrloc timer interval must have the record keys of the new
# registration on every node, also on a node with sql_write_mode
# "write-back" (the S-CSCF seed). Such a node keeps a deleted contact, and
# with it the record, in memory until the timer removed the database row.
# OpenSIPS 0.2.5 to 0.2.7 continued that record with its old keys and their
# change counter and refused the keys of the new registration as older: the
# seed, and the database it writes, kept e.g. the old auth_ts and the old
# P-Access-Network-Info.
#
# Node 1 has no database and takes the REGISTERs (an S-CSCF worker); node 2
# writes to sqlite. Each user registers and refreshes once (six key changes),
# waits until node 2 wrote the contact, deregisters and registers at once
# with another Call-ID (three key changes). The key "call" on node 2 must
# then be the Call-ID of the second registration.
#
#   test/usrloc-kv-reregister-write-back/run.sh [image]   (default: the image of ../../VERSION)
#
# MODULES=<dir> mounts the usrloc.so found in <dir> over the image's, to
# test a locally built module. USERS=<n> (default 20).
set -euo pipefail
dir=$(cd "$(dirname "$0")" && pwd)
image=${1:-harbor.volte.io/cnaas/opensips:$(cat "$dir/../../VERSION")}
users=${USERS:-20}
timer=4
net=opensips-kv-rereg-net
work=$(mktemp -d)
moddir=/usr/lib/x86_64-linux-gnu/opensips/modules
cleanup_docker() {
    docker rm -f kv-rereg-1 kv-rereg-2 kv-rereg-ue >/dev/null 2>&1 || true
    docker network rm "$net" >/dev/null 2>&1 || true
}
trap 'cleanup_docker; rm -rf "$work"' EXIT
cleanup_docker
docker network create --subnet 172.30.97.0/24 "$net" >/dev/null

mounts=()
if [ -n "${MODULES:-}" ] && [ -f "$MODULES/usrloc.so" ]; then
    mounts+=(-v "$MODULES/usrloc.so:$moddir/usrloc.so:ro")
fi

# node <id> <ip> <peer id> <peer ip> <db: yes|no>
node() {
    sed -e "s/MY_ID/$1/; s/MY_IP/$2/g; s/PEER_ID/$3/; s/PEER_IP/$4/; s/TIMER/$timer/" \
        "$dir/node.cfg" > "$work/node$1.cfg"
    local start='exec opensips -F -f /etc/opensips/opensips.cfg'
    if [ "$5" = yes ]; then
        sed -i 's/^#DB //' "$work/node$1.cfg"
        start="python3 -c 'import sqlite3
db = sqlite3.connect(\"/tmp/usrloc.db\")
for f in (\"standard\", \"usrloc\"):
    db.executescript(open(\"/usr/share/opensips/sqlite/%s-create.sql\" % f).read())
db.commit()' && $start"
    fi
    docker run -d --name "kv-rereg-$1" --network "$net" --ip "$2" \
        --entrypoint sh "${mounts[@]}" \
        -v "$work/node$1.cfg:/etc/opensips/opensips.cfg:ro" "$image" -c "$start" >/dev/null
}

mi() { docker exec "kv-rereg-$1" opensips-cli -x mi "${@:2}" 2>/dev/null; }

link_state() {
    mi "$1" clusterer_list | python3 -c 'import json,sys
d=json.load(sys.stdin)
print(d["Clusters"][0]["Nodes"][0]["link_state"])' 2>/dev/null || echo "?"
}

# The UE keeps one address, so that both registrations have the same contact.
register() {
    docker run --rm --name kv-rereg-ue --network "$net" --ip 172.30.97.20 \
        --entrypoint python3 -v "$dir/register.py:/register.py:ro" "$image" \
        -I -u /register.py 172.30.97.11 "$users" "$@"
}

node 1 172.30.97.11 2 172.30.97.12 no
node 2 172.30.97.12 1 172.30.97.11 yes
for i in $(seq 1 30); do
    [ "$(link_state 1)" = Up ] && [ "$(link_state 2)" = Up ] && break
    sleep 1
done
[ "$(link_state 1)" = Up ] || { echo "FAIL link never came Up"; docker logs kv-rereg-2 2>&1 | tail -5; exit 1; }

register first 1 600
register first 2 600
sleep $((timer * 2 + 1))    # node 2 writes the contacts to the database
# Deregistration and new registration in one run, well inside one timer interval.
docker run --rm --name kv-rereg-ue --network "$net" --ip 172.30.97.20 \
    --entrypoint sh -v "$dir/register.py:/register.py:ro" "$image" -c \
    "python3 -I -u /register.py 172.30.97.11 $users first 3 0 && python3 -I -u /register.py 172.30.97.11 $users second 1 600"
sleep 1     # replication is asynchronous

rc=0
for n in 1 2; do
    mi "$n" ul_dump > "$work/dump$n.json"
    python3 -I - "$work/dump$n.json" "$n" "$users" <<'PY' || rc=1
import json, sys
dump, node, users = json.load(open(sys.argv[1])), sys.argv[2], int(sys.argv[3])
aors = [a for dom in dump["Domains"] for a in dom.get("AORs", [])]
bad = []
for a in aors:
    kv = a.get("KV-Store") or {}
    if isinstance(kv, str):
        kv = json.loads(kv)
    if not str(kv.get("call", "")).startswith("second-") or kv.get("k3") != "three":
        bad.append((a["AOR"], kv.get("call"), kv.get("_urec_kv_seq")))
ok = len(aors) == users and not bad
print("%s node %s: %d records, %d without the keys of the second registration%s" % (
    "ok  " if ok else "FAIL", node, len(aors), len(bad),
    "" if not bad else ", e.g. %s has call=%s, change %s" % bad[0]))
sys.exit(0 if ok else 1)
PY
done
if [ "$rc" != 0 ]; then
    docker logs kv-rereg-2 2>&1 | grep -iE "error|crit" | tail -5
fi
exit "$rc"
