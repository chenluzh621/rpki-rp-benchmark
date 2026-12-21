#!/bin/sh

# ca1.cer has a positive 21-octet serial number, exceeding RFC 5280
# section 4.1.2.2. This benchmark expects rejection of its complete branch.
. tools/checks.sh
. rp/$RP.sh

# Generate independent keys for every object, as the baseline test does.
BARRY_GENERATE_KEYS=1
run_barry
unset BARRY_GENERATE_KEYS
run_rp

# The expected output excludes ca1 and retains only the ca2 branch.
check_vrps \
	"10.2.1.0/24-24 => AS64503" \
	"10.2.2.0/24-24 => AS64504"

check_http_requests \
	"/$TEST/ta.cer 200" \
	"/$TEST/notification.xml 200" \
	"/$TEST/snapshot.xml 200"

check_rsync_requests
