#!/bin/bash
# Behaviour test for the "caller-prefs" flag of lookup(): the registrar
# applies Accept-Contact, Reject-Contact and Request-Disposition: no-fork to
# the contacts of the callee (RFC 3841, TS 24.229 5.4.3.3). Runs the OpenSIPS
# image with opensips.cfg against the UEs in check.py (host network,
# 127.0.0.1). OpenSIPS 0.2.11 and older do not know the flag and refuse the
# config.
#
#   test/caller-prefs/run.sh [image]   (default: the scscf image of ../../VERSION)
#
# MODULES=<dir> mounts the registrar.so found in <dir> over the image's, to
# test a locally built module.
set -euo pipefail
dir=$(cd "$(dirname "$0")" && pwd)
image=${1:-harbor.volte.io/cnaas/opensips:$(cat "$dir/../../VERSION")-scscf}
name=opensips-caller-prefs-test
moddir=/usr/lib/x86_64-linux-gnu/opensips/modules
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT

mounts=()
if [ -n "${MODULES:-}" ] && [ -f "$MODULES/registrar.so" ]; then
    mounts+=(-v "$MODULES/registrar.so:$moddir/registrar.so:ro")
fi

docker rm -f "$name" >/dev/null 2>&1 || true
docker run -d --name "$name" --network host --entrypoint opensips \
    -v "$dir/opensips.cfg:/etc/opensips/opensips.cfg:ro" "${mounts[@]}" "$image" \
    -F -f /etc/opensips/opensips.cfg >/dev/null
rc=0
python3 -I -u "$dir/check.py" || rc=$?
if [ "$rc" != 0 ]; then
    docker logs "$name" 2>&1 | grep -iE "error|warn|crit|caller pref" | tail -20
fi
if docker logs "$name" 2>&1 | grep -qE "CRITICAL|signal 11|segfault|BUG"; then
    echo "FAIL OpenSIPS logged a crash or a bug"
    rc=1
fi
exit "$rc"
