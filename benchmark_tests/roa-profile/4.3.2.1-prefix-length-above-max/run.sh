#!/bin/sh

# Extend only roa1-1.roa's IPv4 address BIT STRING from 24 to 33 significant
# bits. RFC 9582 section 4.3.2.1 limits an IPv4 address to SIZE(0..32).
. tools/checks.sh
. rp/$RP.sh
. "$SRCDIR/../../der-decoding/common.sh"
. "$SRCDIR/../common.sh"

unset BARRY_GENERATE_KEYS
run_barry
mutate_roa_payload prefix-length-above-max
run_rp

check_vrps \
	"10.1.2.0/24-24 => AS64502" \
	"10.2.1.0/24-24 => AS64503" \
	"10.2.2.0/24-24 => AS64504"

check_http_requests \
	"/$TEST/ta.cer 200" \
	"/$TEST/notification.xml 200" \
	"/$TEST/snapshot.xml 200"

check_rsync_requests
