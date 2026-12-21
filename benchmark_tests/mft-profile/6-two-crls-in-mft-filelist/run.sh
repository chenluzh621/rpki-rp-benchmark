#!/bin/sh

# ca1.mft lists two CRLs and both are present at the publication point.
# Reject ca1 while continuing with the otherwise-valid ca2 branch.
. tools/checks.sh
. rp/$RP.sh

CRL_DIR="sandbox/rsyncd/content/$TEST/ca1"
SNAPSHOT="sandbox/apache2/content/$TEST/snapshot.xml"

BARRY_GENERATE_KEYS=1
run_barry
unset BARRY_GENERATE_KEYS

# Prove that rd produced exactly two published CRLs and that ca1.mft lists both.
PUBLISHED_CRL_COUNT=$(find "$CRL_DIR" -maxdepth 1 -type f -name '*.crl' | wc -l)
test "$PUBLISHED_CRL_COUNT" -eq 2 \
	|| fail "ca1 publication point contains $PUBLISHED_CRL_COUNT CRLs, expected 2"

MFT_CRL_COUNT=$(awk -F, '
	$1 == "ca1.mft" && $3 == "IA5String" &&
	$2 ~ /\.file$/ && $4 ~ /\.crl$/ { count++ }
	END { print count + 0 }
' "$SANDBOX/barry.txt")
test "$MFT_CRL_COUNT" -eq 2 \
	|| fail "ca1.mft lists $MFT_CRL_COUNT CRLs, expected 2"

for CRL_NAME in ca1.crl ca1-alt.crl; do
	test -f "$CRL_DIR/$CRL_NAME" \
		|| fail "$CRL_NAME is absent from rsync"
	grep -Fq "<publish uri=\"rsync://localhost:8873/rpki/$TEST/ca1/$CRL_NAME\">" \
		"$SNAPSHOT" || fail "$CRL_NAME is absent from the RRDP snapshot"
	awk -F, -v name="$CRL_NAME" '
		$1 == "ca1.mft" && $3 == "IA5String" && $4 == name &&
		$2 ~ /\.file$/ { found = 1 }
		END { exit found ? 0 : 1 }
	' "$SANDBOX/barry.txt" || fail "ca1.mft does not list $CRL_NAME"
done

run_rp

check_vrps \
	"10.2.1.0/24-24 => AS64503" \
	"10.2.2.0/24-24 => AS64504"

check_http_requests \
	"/$TEST/ta.cer 200" \
	"/$TEST/notification.xml 200" \
	"/$TEST/snapshot.xml 200"

check_rsync_requests
