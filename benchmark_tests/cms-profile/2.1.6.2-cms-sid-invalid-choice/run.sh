#!/bin/sh

# roa1-1.roa uses issuerAndSerialNumber instead of the required SKI choice.
# Keep SignerInfo.version 3 as requested. RFC 5652, Section 5.3 would require
# version 1 for this sid choice; the sid/version conflict is intentional.
. tools/checks.sh
. rp/$RP.sh

BARRY_GENERATE_KEYS=1
run_barry
unset BARRY_GENERATE_KEYS

SID_ISSUER=$(awk -F, '
	$1 == "roa1-1.roa" &&
	$2 == "obj.content.signerInfos.0.sid.issuerAndSerialNumber.issuer.rdnSequence" {
		print $4
	}
' "$SANDBOX/barry.txt")
EE_ISSUER=$(awk -F, '
	$1 == "roa1-1.roa" &&
	$2 == "obj.content.certificates.0.tbsCertificate.issuer.rdnSequence" {
		print $4
	}
' "$SANDBOX/barry.txt")
SID_SERIAL=$(awk -F, '
	$1 == "roa1-1.roa" &&
	$2 == "obj.content.signerInfos.0.sid.issuerAndSerialNumber.serialNumber" {
		print $4
	}
' "$SANDBOX/barry.txt")
EE_SERIAL=$(awk -F, '
	$1 == "roa1-1.roa" &&
	$2 == "obj.content.certificates.0.tbsCertificate.serialNumber" { print $4 }
' "$SANDBOX/barry.txt")
test -n "$SID_ISSUER" && test "$SID_ISSUER" != "NULL" \
	&& test "$SID_ISSUER" = "$EE_ISSUER" \
	|| fail "roa1-1.roa SID issuer does not match its EE certificate issuer"
test "$SID_SERIAL" = "0x01" && test "$SID_SERIAL" = "$EE_SERIAL" \
	|| fail "roa1-1.roa SID serial does not match its EE certificate serial"
grep -Fqx \
	'roa1-1.roa,obj.content.signerInfos.0.sid.subjectKeyIdentifier,OCTET STRING,NULL' \
	"$SANDBOX/barry.txt" \
	|| fail "roa1-1.roa still uses the subjectKeyIdentifier SID choice"
grep -Fqx 'roa1-1.roa,obj.content.signerInfos.0.version,INTEGER,0x03' \
	"$SANDBOX/barry.txt" \
	|| fail "roa1-1.roa SignerInfo.version is not 3"

# Verify the cryptographic signature using the embedded certificate, despite
# the intentional profile violation and sid/version conflict.
SID_WORK="$SANDBOX/sid-choice"
mkdir -p "$SID_WORK"
openssl cms -verify -binary -inform DER \
	-in "sandbox/rsyncd/content/$TEST/ca1/roa1-1.roa" -noverify \
	-out "$SID_WORK/content.der" \
	> "$SID_WORK/verify.log" 2>&1 \
	|| fail "roa1-1.roa CMS signature does not verify with issuerAndSerialNumber"

run_rp

check_vrps \
	"10.1.2.0/24-24 => AS64502" \
	"10.2.1.0/24-24 => AS64503" \
	"10.2.2.0/24-24 => AS64504"

check_http_requests \
	"/$TEST/ta.cer 200" \
	"/$TEST/notification.xml 200" \
	"/$TEST/snapshot.xml 200"

check_rsync_requests
