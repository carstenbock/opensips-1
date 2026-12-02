#!/bin/bash
# Behaviour test for helm KI-372: a contact removed after a Cx RTR is
# reported with the reg event the script chose, "deactivated" (the UE is to
# register again, TS 24.229 5.4.1.5 and 5.1.1.7) or "rejected", and an
# ordinary removal afterwards is "unregistered" again. OpenSIPS 0.2.5 and
# older know no reginfo_removal_event() and do not start with this config.
#
#   test/reginfo-removal-event/run.sh [image]   (default: the image of ../../VERSION)
#
# MODULES=<dir> mounts the presence.so / pua_reginfo.so found in <dir> over
# the image's, to test locally built modules.
set -euo pipefail
dir=$(cd "$(dirname "$0")" && pwd)
image=${1:-harbor.volte.io/cnaas/opensips:$(cat "$dir/../../VERSION")}
name=opensips-reginfo-removal-event-test
moddir=/usr/lib/x86_64-linux-gnu/opensips/modules
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT

mounts=()
for m in presence pua_reginfo; do
    if [ -n "${MODULES:-}" ] && [ -f "$MODULES/$m.so" ]; then
        mounts+=(-v "$MODULES/$m.so:$moddir/$m.so:ro")
    fi
done

docker rm -f "$name" >/dev/null 2>&1 || true
docker run -d --name "$name" --network host --entrypoint sh \
    -v "$dir/opensips.cfg:/etc/opensips/opensips.cfg:ro" "${mounts[@]}" "$image" \
    -c 'cp -r /usr/share/opensips/dbtext/opensips /tmp/db && exec opensips -F -f /etc/opensips/opensips.cfg' >/dev/null
rc=0
OPENSIPS_CONTAINER=$name python3 -I -u "$dir/check.py" || rc=$?
if [ "$rc" != 0 ]; then
    docker logs "$name" 2>&1 | grep -iE "error|warn|crit" | tail -20
fi
exit "$rc"
