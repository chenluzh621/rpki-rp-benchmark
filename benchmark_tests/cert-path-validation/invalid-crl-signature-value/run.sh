#!/bin/sh

# ca1.crl's DER structure and signed fields are valid, but its signature does
# not verify under ca1.cer. The ca1 branch must be rejected.
. tools/checks.sh
. rp/$RP.sh
. "$SRCDIR/../common.sh"

generate_repository

openssl x509 -inform DER -in "$CPV_CA1" -out "$CPV_WORK/ca1.pem" \
	|| fail "Cannot decode ca1.cer"
openssl crl -inform DER -in "$CPV_CA1_CRL" -noout \
	|| fail "ca1.crl is not valid DER"
if openssl crl -inform DER -in "$CPV_CA1_CRL" -noout -verify \
	-CAfile "$CPV_WORK/ca1.pem" > "$CPV_WORK/verify.log" 2>&1; then
	fail "ca1.crl's deliberately invalid signature unexpectedly verifies"
fi
grep -Eqi 'signature failure|verification failure|verify failure' \
	"$CPV_WORK/verify.log" \
	|| fail "OpenSSL did not report a CRL signature failure"

run_rp
check_ca1_branch_rejected
