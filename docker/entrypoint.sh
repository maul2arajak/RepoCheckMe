#!/bin/sh
set -eu

if ! freshclam --stdout --config-file=/etc/clamav/freshclam.conf; then
    printf '%s\n' "ClamAV signature update failed; refusing to start without a verified update." >&2
    exit 1
fi

freshclam --daemon --stdout --config-file=/etc/clamav/freshclam.conf
exec /app/repocheckme
