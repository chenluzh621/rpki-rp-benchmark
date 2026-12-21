#!/bin/sh

# ca1.cer's CRLDP contains one DistributionPoint and the fullName choice, but
# fullName contains no GeneralName and therefore no URI.
. tools/checks.sh
. rp/$RP.sh
. "$SRCDIR/../../der-decoding/common.sh"
. "$SRCDIR/../4.8.6-common.sh"

crldp_mutate_ca empty-full-name

awk '
	/X509v3 CRL Distribution Points:/ { in_crldp = 1; next }
	in_crldp && /^            [^[:space:]]/ { exit }
	in_crldp { print }
' "$CRLDP_WORK/certificate.txt" > "$CRLDP_WORK/crldp.txt"
FULL_NAME_COUNT=$(grep -Fc "Full Name:" "$CRLDP_WORK/crldp.txt")
test "$FULL_NAME_COUNT" -eq 1 \
	|| fail "ca1.cer's CRLDP does not contain exactly one fullName"
if grep -Fq "URI:" "$CRLDP_WORK/crldp.txt"; then
	fail "ca1.cer's empty CRLDP fullName unexpectedly contains a URI"
fi

crldp_check_rejected_branch
