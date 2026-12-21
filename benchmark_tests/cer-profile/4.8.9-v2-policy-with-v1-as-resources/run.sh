#!/bin/sh

# ca1.cer combines the v2 Certificate Policy with the v1 AS resources OID.
. tools/checks.sh
. rp/$RP.sh
. "$SRCDIR/../../der-decoding/common.sh"
. "$SRCDIR/../4.8.5-common.sh"
. "$SRCDIR/../4.8.9-policy-resource-common.sh"

unset BARRY_GENERATE_KEYS
run_barry
policy_resource_mutate_policy_v2
policy_resource_verify_ca_oids \
	"sandbox/rsyncd/content/$TEST/ta/ca1.cer" \
	ipAddr-asNumberv2 sbgp-ipAddrBlockv2 sbgp-autonomousSysNum
run_rp

check_vrps \
	"10.2.1.0/24-24 => AS64503" \
	"10.2.2.0/24-24 => AS64504"

check_http_requests \
	"/$TEST/ta.cer 200" \
	"/$TEST/notification.xml 200" \
	"/$TEST/snapshot.xml 200"

check_rsync_requests
