#!/bin/sh

# roa1-1.roa's address is encoded as OCTET STRING instead of BIT STRING.
# BaRRy signs the raw eContent from RD and computes all publication hashes.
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
