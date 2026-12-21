#!/bin/sh

# Corrupt only ca1.mft SignerInfo.signature after repository generation.
# RFC 6488 Section 3 requires a valid CMS signature.  On a cold start, an
# invalid manifest excludes both CA1 ROAs (RFC 9286 Sections 6.2 and 6.6).
. tools/checks.sh
. rp/$RP.sh
. "$SRCDIR/../common.sh"

mkdir -p "$CMS_WORK"
unset BARRY_GENERATE_KEYS
run_barry

cp "$MANIFEST" "$CMS_WORK/original.mft"

openssl cms -verify -binary -inform DER -in "$MANIFEST" -noverify \
	-out "$CMS_WORK/original-content.der" \
	-signer "$CMS_WORK/ee.pem" \
	> "$CMS_WORK/original-verify.log" 2>&1 \
	|| fail "The original $MANIFEST does not have a valid CMS signature"

# BaRRy currently emits one 2048-bit RSA CMS signature as the final DER
# value.  Validate that layout before relying on the last file byte.
openssl asn1parse -inform DER -in "$MANIFEST" \
	> "$CMS_WORK/original-asn1.txt" 2>&1 \
	|| fail "Cannot parse the original $MANIFEST"
tail -n 1 "$CMS_WORK/original-asn1.txt" \
	| grep -Eq 'd=5[[:space:]]+hl=4 l=[[:space:]]*256 prim:[[:space:]]+OCTET STRING' \
	|| fail "$MANIFEST does not end in the expected CMS signature OCTET STRING"

# Flip only the last bit of the CMS signature OCTET STRING.
perl - "$MANIFEST" <<'PERL'
use strict;
use warnings;

my ($path) = @ARGV;
open my $input, '<:raw', $path or die "Cannot open $path: $!\n";
local $/;
my $mft = <$input>;
close $input;
die "Manifest is too short to contain a 256-byte signature\n"
	if length($mft) < 256;
substr($mft, -1, 1) = chr(ord(substr($mft, -1, 1)) ^ 0x01);

open my $output, '>:raw', $path or die "Cannot write $path: $!\n";
print {$output} $mft;
close $output;
PERL
test "$?" -eq 0 || fail "Cannot mutate ca1.mft CMS signature"

# Prove that the signature mutation changed exactly the last file byte.
cmp -l "$CMS_WORK/original.mft" "$MANIFEST" > "$CMS_WORK/file-diff.txt"
test "$(wc -l < "$CMS_WORK/file-diff.txt")" -eq 1 \
	|| fail "The signature mutation changed more than one manifest byte"
MFT_SIZE=$(wc -c < "$MANIFEST")
DIFF_OFFSET=$(awk 'NR == 1 { print $1 }' "$CMS_WORK/file-diff.txt")
test "$DIFF_OFFSET" -eq "$MFT_SIZE" \
	|| fail "The signature mutation did not change the final signature byte"

# The original eContent (including fileList hashes) and EE certificate stay
# byte-identical; only signature verification must fail.
openssl cms -verify -binary -inform DER -in "$MANIFEST" -noverify -nosigs \
	-out "$CMS_WORK/mutated-content.der" \
	> "$CMS_WORK/mutated-content-extract.log" 2>&1 \
	|| fail "Cannot extract eContent after the signature-only mutation"
cmp -s "$CMS_WORK/original-content.der" "$CMS_WORK/mutated-content.der" \
	|| fail "The signature-only mutation unexpectedly changed manifest eContent"

if openssl cms -verify -binary -inform DER -in "$MANIFEST" -noverify \
	-out "$CMS_WORK/unexpected-verified-content.der" \
	> "$CMS_WORK/mutated-verify.log" 2>&1; then
	fail "The mutated $MANIFEST unexpectedly passed CMS verification"
fi

# A manifest does not list itself; the parent manifest lists ca1.cer, not
# ca1.mft.  Only the RRDP payload and its snapshot hash need updating.
replace_snapshot_object "$SNAPSHOT" \
	"rsync://localhost:8873/rpki/$TEST/ca1/ca1.mft" "$MANIFEST"
realign_snapshot_hash "$SNAPSHOT" "$NOTIFICATION"

run_rp
check_vrps \
	"10.2.1.0/24-24 => AS64503" \
	"10.2.2.0/24-24 => AS64504"

check_http_requests \
	"/$TEST/ta.cer 200" \
	"/$TEST/notification.xml 200" \
	"/$TEST/snapshot.xml 200"
check_rsync_requests
