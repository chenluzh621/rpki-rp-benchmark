#!/bin/sh

# Generate a zero-length SignerInfo.signature directly from RD.
# BaRRy computes the manifest and RRDP hashes over the final ROA bytes.
. tools/checks.sh
. rp/$RP.sh
. "$SRCDIR/../../cms-signature/common.sh"

unset BARRY_GENERATE_KEYS
run_barry
EMPTY_SIGNATURE_WORK="$CMS_WORK/empty-signature"
mkdir -p "$EMPTY_SIGNATURE_WORK"

openssl asn1parse -inform DER -in "$ROA" \
	> "$EMPTY_SIGNATURE_WORK/asn1.txt" 2>&1 \
	|| fail "Cannot parse the empty-signature ROA"
tail -n 1 "$EMPTY_SIGNATURE_WORK/asn1.txt" \
	| grep -Eq 'd=5[[:space:]]+hl=2 l=[[:space:]]*0 prim:[[:space:]]+OCTET STRING[[:space:]]*$' \
	|| fail "SignerInfo.signature is not an empty OCTET STRING"
openssl cms -cmsout -inform DER -in "$ROA" -print \
	> "$EMPTY_SIGNATURE_WORK/cms-print.txt" 2>&1 \
	|| fail "The empty-signature ROA is not valid DER CMS"
assert_invalid_cms_signature

run_rp
check_only_target_roa_rejected
