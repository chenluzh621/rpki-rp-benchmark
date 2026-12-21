#!/bin/sh

# ca1.mft has an empty fileList, but its CRL and both ROAs remain published.
# RFC 9286 sections 6 and 7 require a listed CRL; handle this as a failed fetch
# under section 6.6. On a cold start, only the valid ca2 branch yields VRPs.
. tools/checks.sh
. rp/$RP.sh

BARRY_GENERATE_KEYS=1
run_barry
unset BARRY_GENERATE_KEYS
run_rp

check_vrps \
	"10.2.1.0/24-24 => AS64503" \
	"10.2.2.0/24-24 => AS64504"

check_http_requests \
	"/$TEST/ta.cer 200" \
	"/$TEST/notification.xml 200" \
	"/$TEST/snapshot.xml 200"

check_rsync_requests
