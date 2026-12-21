#!/bin/sh

# The self-signed TA has an AKI whose 20-octet keyIdentifier differs from its
# SKI. Rejection of the trust anchor must invalidate the complete repository.
. tools/checks.sh
. rp/$RP.sh

BARRY_GENERATE_KEYS=1
run_barry
unset BARRY_GENERATE_KEYS

TA="sandbox/rsyncd/content/$TEST/ta.cer"
TA_HTTP="sandbox/apache2/content/$TEST/ta.cer"
WORK="$SANDBOX/ta-check"
EXPECTED_AKI="000102030405060708090a0b0c0d0e0f10111213"
mkdir -p "$WORK"

openssl x509 -inform DER -in "$TA" -noout -ext subjectKeyIdentifier \
	> "$WORK/ski.txt" 2>&1 || fail "Cannot read ta.cer's SKI"
openssl x509 -inform DER -in "$TA" -noout -ext authorityKeyIdentifier \
	> "$WORK/aki.txt" 2>&1 || fail "Cannot read ta.cer's AKI"

TA_SKI=$(sed -n '2,$p' "$WORK/ski.txt" \
	| tr -cd '0-9A-Fa-f' | tr 'A-F' 'a-f')
TA_AKI=$(sed -n '2,$p' "$WORK/aki.txt" \
	| tr -cd '0-9A-Fa-f' | tr 'A-F' 'a-f')
test "${#TA_SKI}" -eq 40 \
	|| fail "ta.cer's SKI is not a 20-octet keyIdentifier"
test "${#TA_AKI}" -eq 40 \
	|| fail "ta.cer's AKI is not a 20-octet keyIdentifier"
test "$TA_AKI" = "$EXPECTED_AKI" \
	|| fail "ta.cer does not contain the intended AKI"
test "$TA_AKI" != "$TA_SKI" \
	|| fail "ta.cer's AKI unexpectedly matches its SKI"

# Confirm that the AKI is non-critical and otherwise has the intended shape.
openssl asn1parse -inform DER -in "$TA" \
	> "$WORK/asn1.txt" 2>&1 || fail "ta.cer is not valid DER"
AKI_COUNT=$(grep -c 'X509v3 Authority Key Identifier' "$WORK/asn1.txt")
test "$AKI_COUNT" -eq 1 || fail "ta.cer must contain exactly one AKI"
if grep -A1 'X509v3 Authority Key Identifier' "$WORK/asn1.txt" \
	| grep -q 'BOOLEAN'; then
	fail "ta.cer's AKI is unexpectedly critical"
fi

# BaRRy constructs and signs the TA directly from RD, so no post-generation
# signature repair is needed. Confirm both published TA copies are identical.
cmp -s "$TA" "$TA_HTTP" || fail "The HTTP and rsync TA copies differ"

run_rp

# The negative test expects zero VRPs.
check_vrps

check_http_requests \
	"/$TEST/ta.cer 200"

check_rsync_requests
