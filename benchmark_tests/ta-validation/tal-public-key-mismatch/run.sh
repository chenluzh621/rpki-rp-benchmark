#!/bin/sh

# RFC 8630 requires the TAL and the retrieved TA certificate to use the same
# public key. Both TAL URIs point to the same self-signed TA certificate.
. tools/checks.sh
. rp/$RP.sh

# Generate independent keys, as in the valid baseline.
BARRY_GENERATE_KEYS=1
run_barry
unset BARRY_GENERATE_KEYS

TA="sandbox/rsyncd/content/$TEST/ta.cer"
TA_HTTP="sandbox/apache2/content/$TEST/ta.cer"
CA="sandbox/rsyncd/content/$TEST/ta/ca1.cer"
TAL="$(rp_tal_path)"
WORK="$SANDBOX/ta-check"
mkdir -p "$WORK" || fail "Cannot create $WORK"

openssl x509 -inform DER -in "$TA" -noout -pubkey \
	> "$WORK/ta-key.pem" || fail "Cannot read ta.cer's public key"
openssl x509 -inform DER -in "$CA" -noout -pubkey \
	> "$WORK/ca1-key.pem" || fail "Cannot read ca1.cer's public key"
if cmp -s "$WORK/ta-key.pem" "$WORK/ca1-key.pem"; then
	fail "The replacement public key unexpectedly matches ta.cer's public key"
fi

# Keep the URI section and blank separator. The PEM body is the base64 DER
# SubjectPublicKeyInfo required by the TAL format.
sed '/^$/q' "$TAL" > "$WORK/replacement.tal" \
	|| fail "Cannot copy the TAL URI section"
sed '1d;$d' "$WORK/ca1-key.pem" >> "$WORK/replacement.tal" \
	|| fail "Cannot write the replacement TAL public key"
mv "$WORK/replacement.tal" "$TAL" || fail "Cannot install the modified TAL"

cmp -s "$TA" "$TA_HTTP" || fail "The HTTP and rsync TA copies differ"

run_rp

# Rejection of the trust anchor invalidates the whole repository.
check_vrps

check_http_requests \
	"/$TEST/ta.cer 200"

check_rsync_requests
