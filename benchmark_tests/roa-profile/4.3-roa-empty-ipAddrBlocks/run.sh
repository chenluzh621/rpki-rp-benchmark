#!/bin/sh

# roa1-1.roa's eContent.ipAddrBlocks is present but contains no elements.
# Only the other three ROAs contribute VRPs. Empty content also yields no
# VRP if accepted, so RP logs are needed to establish correct rejection.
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
