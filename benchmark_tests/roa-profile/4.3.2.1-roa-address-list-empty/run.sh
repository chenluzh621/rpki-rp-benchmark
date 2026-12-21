#!/bin/sh

# roa1-1.roa has one IPv4 ROAIPAddressFamily with an empty addresses list.
# Only the other three ROAs contribute VRPs. An accepted empty list also
# yields no VRP, so RP logs are needed to establish correct rejection.
. tools/checks.sh
. rp/$RP.sh

unset BARRY_GENERATE_KEYS
run_barry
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
