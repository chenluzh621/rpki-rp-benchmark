#!/bin/sh

# Replace roa1-1.roa's IPv4 prefix with the equivalent IPv4-mapped IPv6
# prefix ::ffff:10.1.1.0/120. RFC 9582 section 4.3.1 forbids this form.
. tools/checks.sh
. rp/$RP.sh
. "$SRCDIR/../../der-decoding/common.sh"
. "$SRCDIR/../common.sh"

unset BARRY_GENERATE_KEYS
run_barry
mutate_roa_afi ipv4-mapped-ipv6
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
