#!/bin/sh

# ca1.crl has a profile-conforming issuer Name, but it does not equal the
# subject Name of its issuing CA certificate. The ca1 branch must be rejected.
. tools/checks.sh
. rp/$RP.sh
. "$SRCDIR/../common.sh"

generate_repository

CA1_SUBJECT=$(openssl x509 -inform DER -in "$CPV_CA1" -noout \
	-subject -nameopt RFC2253) \
	|| fail "Cannot read ca1.cer's subject"
CRL_ISSUER=$(openssl crl -inform DER -in "$CPV_CA1_CRL" -noout \
	-issuer -nameopt RFC2253) \
	|| fail "Cannot read ca1.crl's issuer"
CA1_SUBJECT=${CA1_SUBJECT#subject=}
CRL_ISSUER=${CRL_ISSUER#issuer=}

test "$CRL_ISSUER" = "CN=crl-issuer-name-mismatch" \
	|| fail "ca1.crl has unexpected issuer: $CRL_ISSUER"
test "$CRL_ISSUER" != "$CA1_SUBJECT" \
	|| fail "ca1.crl's issuer unexpectedly equals ca1.cer's subject"

openssl asn1parse -inform DER -in "$CPV_CA1_CRL" \
	> "$CPV_WORK/crl-asn1.txt" 2>&1 \
	|| fail "ca1.crl is not valid DER"
grep -Eq 'PRINTABLESTRING[[:space:]]+:crl-issuer-name-mismatch$' \
	"$CPV_WORK/crl-asn1.txt" \
	|| fail "ca1.crl's issuer commonName is not the expected PrintableString"

run_rp
check_ca1_branch_rejected
