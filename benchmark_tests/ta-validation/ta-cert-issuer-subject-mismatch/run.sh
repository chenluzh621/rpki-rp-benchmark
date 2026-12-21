#!/bin/sh

# The TA issuer and subject each contain one valid PrintableString commonName,
# but the two CN values differ. The complete repository must be rejected.
. tools/checks.sh
. rp/$RP.sh

TA="sandbox/rsyncd/content/$TEST/ta.cer"
TA_HTTP="sandbox/apache2/content/$TEST/ta.cer"
WORK="$SANDBOX/ta-check"
EXPECTED_ISSUER="issuer=CN=ta-issuer-common-name"
EXPECTED_SUBJECT="subject=CN=ta-subject-common-name"
mkdir -p "$WORK"

# Bootstrap the repository with a syntactically valid placeholder AKI, then
# read the SKI that BaRRy derived from the actual TA key. Regenerate with that
# value so the final AKI and SKI match without duplicating BaRRy's key-slot
# selection logic in this script.
TA_KEY_ID=0x0000000000000000000000000000000000000000
export TA_KEY_ID
run_barry

openssl x509 -inform DER -in "$TA" -noout -ext subjectKeyIdentifier \
	> "$WORK/bootstrap-ski.txt" 2>&1 \
	|| fail "Cannot read bootstrap ta.cer's SKI"
BOOTSTRAP_SKI=$(sed -n '2,$p' "$WORK/bootstrap-ski.txt" \
	| tr -cd '0-9A-Fa-f' | tr 'A-F' 'a-f')
test "${#BOOTSTRAP_SKI}" -eq 40 \
	|| fail "Bootstrap ta.cer's SKI is not 20 octets"

TA_KEY_ID="0x$BOOTSTRAP_SKI"
export TA_KEY_ID
run_barry

openssl x509 -inform DER -in "$TA" -noout \
	-issuer -subject -nameopt RFC2253 \
	> "$WORK/names.txt" 2>&1 || fail "Cannot read ta.cer's Names"
ISSUER=$(sed -n '1p' "$WORK/names.txt")
SUBJECT=$(sed -n '2p' "$WORK/names.txt")
test "$ISSUER" = "$EXPECTED_ISSUER" \
	|| fail "ta.cer does not contain the intended issuer Name"
test "$SUBJECT" = "$EXPECTED_SUBJECT" \
	|| fail "ta.cer does not contain the intended subject Name"
test "$ISSUER" != "issuer=${SUBJECT#subject=}" \
	|| fail "ta.cer's issuer unexpectedly matches its subject"

openssl x509 -inform DER -in "$TA" -noout -ext subjectKeyIdentifier \
	> "$WORK/ski.txt" 2>&1 || fail "Cannot read ta.cer's SKI"
openssl x509 -inform DER -in "$TA" -noout -ext authorityKeyIdentifier \
	> "$WORK/aki.txt" 2>&1 || fail "Cannot read ta.cer's AKI"
TA_SKI=$(sed -n '2,$p' "$WORK/ski.txt" \
	| tr -cd '0-9A-Fa-f' | tr 'A-F' 'a-f')
TA_AKI=$(sed -n '2,$p' "$WORK/aki.txt" \
	| tr -cd '0-9A-Fa-f' | tr 'A-F' 'a-f')
test "${#TA_SKI}" -eq 40 || fail "ta.cer's SKI is not 20 octets"
test "${#TA_AKI}" -eq 40 || fail "ta.cer's AKI is not 20 octets"
test "$TA_AKI" = "$TA_SKI" \
	|| fail "ta.cer's AKI does not match its SKI"
test "0x$TA_AKI" = "$TA_KEY_ID" \
	|| fail "ta.cer's AKI/SKI does not identify its public key"
unset TA_KEY_ID

# BaRRy's Name value encoder uses PrintableString. Check the generated DER
# directly so a future generator change cannot silently alter the string type.
openssl asn1parse -inform DER -in "$TA" \
	> "$WORK/asn1.txt" 2>&1 || fail "ta.cer is not valid DER"
ISSUER_CN_COUNT=$(grep -c \
	'PRINTABLESTRING.*:ta-issuer-common-name$' "$WORK/asn1.txt")
SUBJECT_CN_COUNT=$(grep -c \
	'PRINTABLESTRING.*:ta-subject-common-name$' "$WORK/asn1.txt")
AKI_COUNT=$(grep -c 'X509v3 Authority Key Identifier' "$WORK/asn1.txt")
test "$ISSUER_CN_COUNT" -eq 1 \
	|| fail "ta.cer's issuer CN is not one PrintableString"
test "$SUBJECT_CN_COUNT" -eq 1 \
	|| fail "ta.cer's subject CN is not one PrintableString"
test "$AKI_COUNT" -eq 1 || fail "ta.cer must contain exactly one AKI"
if grep -A1 'X509v3 Authority Key Identifier' "$WORK/asn1.txt" \
	| grep -q 'BOOLEAN'; then
	fail "ta.cer's AKI is unexpectedly critical"
fi

# No post-generation mutation is needed; confirm both published TA copies
# are byte-identical.
cmp -s "$TA" "$TA_HTTP" || fail "The HTTP and rsync TA copies differ"

run_rp

# Rejection of the trust anchor invalidates the whole repository.
check_vrps

check_http_requests \
	"/$TEST/ta.cer 200"

check_rsync_requests
