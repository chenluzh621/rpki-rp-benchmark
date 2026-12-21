#!/bin/sh

# ca1.mft and the ca1 publication point agree, but both omit the CA's CRL.
# A relying party must reject ca1 while continuing with the valid ca2 branch.
. tools/checks.sh
. rp/$RP.sh

CRL_NAME="ca1.crl"
CRL="sandbox/rsyncd/content/$TEST/ca1/$CRL_NAME"
CRL_URI="rsync://localhost:8873/rpki/$TEST/ca1/$CRL_NAME"
SNAPSHOT="sandbox/apache2/content/$TEST/snapshot.xml"
NOTIFICATION="sandbox/apache2/content/$TEST/notification.xml"
UPDATED_SNAPSHOT="$SANDBOX/snapshot-without-$CRL_NAME.xml"

BARRY_GENERATE_KEYS=1
run_barry
unset BARRY_GENERATE_KEYS

# rd controls the signed fileList. BaRRy implicitly generates one CRL for every
# CA, so run.sh removes that generated object from both publication transports.
if awk -F, -v name="$CRL_NAME" '
	$1 == "ca1.mft" && $3 == "IA5String" && $4 == name &&
	$2 ~ /\.file$/ { found = 1 }
	END { exit found ? 0 : 1 }
' "$SANDBOX/barry.txt"; then
	fail "ca1.mft unexpectedly lists $CRL_NAME"
fi
test -f "$CRL" || fail "Barry did not generate the implicit $CRL_NAME"

awk -v marker="  <publish uri=\"$CRL_URI\">" '
	$0 == marker {
		matches++
		removing = 1
		next
	}
	removing && $0 == "  </publish>" {
		removing = 0
		next
	}
	!removing { print }
	END { if (matches != 1 || removing) exit 1 }
' "$SNAPSHOT" > "$UPDATED_SNAPSHOT" \
	|| fail "Cannot remove $CRL_URI from $SNAPSHOT"
mv "$UPDATED_SNAPSHOT" "$SNAPSHOT"
rm "$CRL"

test ! -e "$CRL" || fail "$CRL_NAME still exists in rsync"
if grep -Fq "$CRL_URI" "$SNAPSHOT"; then
	fail "$CRL_NAME still exists in the RRDP snapshot"
fi

# Removing the publish element changes snapshot.xml, so recompute its SHA-256
# hash and update the value advertised by notification.xml.
SNAPSHOT_HASH=$(sha256sum "$SNAPSHOT" | cut -d' ' -f1)
sed -i \
	"s|\(<snapshot uri=\"[^\"]*\" hash=\"\)[0-9a-f]*\(\"/>\)|\1$SNAPSHOT_HASH\2|" \
	"$NOTIFICATION"
grep -Fq "hash=\"$SNAPSHOT_HASH\"" "$NOTIFICATION" \
	|| fail "Cannot update the snapshot hash in $NOTIFICATION"

run_rp

check_vrps \
	"10.2.1.0/24-24 => AS64503" \
	"10.2.2.0/24-24 => AS64504"

check_http_requests \
	"/$TEST/ta.cer 200" \
	"/$TEST/notification.xml 200" \
	"/$TEST/snapshot.xml 200"

check_rsync_requests
