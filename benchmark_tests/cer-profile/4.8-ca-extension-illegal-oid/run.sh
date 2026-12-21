#!/bin/sh

# Insert an unknown critical extension with a valid DER-encoded value into
# ca1.cer, re-sign the certificate, and restore repository consistency.
. tools/checks.sh
. rp/$RP.sh
. "$SRCDIR/../../der-decoding/common.sh"
. "$SRCDIR/../4.8.5-common.sh"

CA="sandbox/rsyncd/content/$TEST/ta/ca1.cer"
TA="sandbox/rsyncd/content/$TEST/ta.cer"
MANIFEST="sandbox/rsyncd/content/$TEST/ta/ta.mft"
SNAPSHOT="sandbox/apache2/content/$TEST/snapshot.xml"
NOTIFICATION="sandbox/apache2/content/$TEST/notification.xml"
WORK="$SANDBOX/certificate-update"

unknown_oid_mutate_certificate() {
	OID_INPUT="$1"
	OID_OUTPUT="$2"
	OID_TBS_OUTPUT="$3"
	OID_VALUE_OUTPUT="$4"

	perl - "$OID_INPUT" "$OID_OUTPUT" "$OID_TBS_OUTPUT" \
	    "$OID_VALUE_OUTPUT" <<'PERL'
use strict;
use warnings;

my ($input, $output, $tbs_output, $value_output) = @ARGV;
open my $fh, '<:raw', $input or die "Cannot open $input: $!\n";
local $/;
my $cert = <$fh>;
close $fh;

sub tlv {
	my ($data, $offset) = @_;
	my $first = ord(substr($data, $offset + 1, 1));
	my ($header, $length);
	if ($first < 128) {
		$header = 2;
		$length = $first;
	} else {
		my $count = $first & 0x7f;
		die "Unsupported DER length\n" if $count < 1 || $count > 4;
		$header = 2 + $count;
		$length = 0;
		for my $i (0 .. $count - 1) {
			$length = ($length << 8)
			    | ord(substr($data, $offset + 2 + $i, 1));
		}
	}
	return ($header, $length, $header + $length);
}

# Non-critical Certificate Policies placeholder:
#   extnID    2.5.29.32
#   extnValue SEQUENCE { SEQUENCE { 1.3.6.1.5.5.7.14.2 } }
my $old = pack('H*',
    '0603551d20040e300c300a06082b06010505070e02');

# Equal-length unknown critical extension:
#   extnID    1.3.6.1.4.1.55555.1
#   critical  TRUE
#   extnValue UTF8String "oid" (DER: 0c 03 6f 69 64)
my $inner = pack('H*', '0c036f6964');
my $new = pack('H*',
    '06092b0601040183b203010101ff0405') . $inner;

die "Unknown extension replacement changes DER length\n"
	if length($old) != length($new);
my $count = ($cert =~ s/\Q$old\E/$new/g);
die "Expected one unknown-extension placeholder, found $count\n"
	if $count != 1;

my ($outer_header, undef, undef) = tlv($cert, 0);
my $tbs_offset = $outer_header;
die "TBSCertificate is not a SEQUENCE\n"
	if ord(substr($cert, $tbs_offset, 1)) != 0x30;
my (undef, undef, $tbs_total) = tlv($cert, $tbs_offset);

open my $out, '>:raw', $output or die "Cannot open $output: $!\n";
print {$out} $cert;
close $out;
open my $tbs, '>:raw', $tbs_output
	or die "Cannot open $tbs_output: $!\n";
print {$tbs} substr($cert, $tbs_offset, $tbs_total);
close $tbs;
open my $value, '>:raw', $value_output
	or die "Cannot open $value_output: $!\n";
print {$value} $inner;
close $value;
PERL
	test "$?" -eq 0 \
		|| fail "Cannot insert unknown critical extension into $OID_INPUT"
}

unset BARRY_GENERATE_KEYS
run_barry
mkdir -p "$WORK"

ORIGINAL_CA_HASH=$(sha256sum "$CA" | cut -d' ' -f1)
unknown_oid_mutate_certificate "$CA" "$WORK/mutated-ca.cer" \
	"$WORK/tbs.der" "$WORK/extension-value.der"
eku_resign_certificate "$WORK/mutated-ca.cer" "$WORK/tbs.der" "$TA" \
	"$WORK/signature.bin" "$WORK/resigned-ca.cer" "$WORK/ta-public.pem"
mv "$WORK/resigned-ca.cer" "$CA"
MUTATED_CA_HASH=$(sha256sum "$CA" | cut -d' ' -f1)
test "$MUTATED_CA_HASH" != "$ORIGINAL_CA_HASH" \
	|| fail "ca1.cer did not change"

openssl x509 -inform DER -in "$CA" -noout -text \
	> "$WORK/certificate.txt" 2>&1 \
	|| fail "Mutated ca1.cer is not valid DER"
OID_COUNT=$(grep -c '1.3.6.1.4.1.55555.1: critical' \
	"$WORK/certificate.txt")
test "$OID_COUNT" -eq 1 \
	|| fail "ca1.cer must contain exactly one intended unknown critical extension"
openssl asn1parse -inform DER -in "$WORK/extension-value.der" \
	> "$WORK/extension-value.txt" 2>&1 \
	|| fail "The unknown extension value is not valid DER"
grep -Eq 'UTF8STRING[[:space:]]*:oid$' \
	"$WORK/extension-value.txt" \
	|| fail "The unknown extension value is not the intended UTF8String"
POLICY_COUNT=$(grep -c 'X509v3 Certificate Policies:' \
	"$WORK/certificate.txt")
test "$POLICY_COUNT" -eq 1 \
	|| fail "The unknown-extension placeholder was not removed cleanly"

rehash_and_resign_manifest \
	"$MANIFEST" "$ORIGINAL_CA_HASH" "$MUTATED_CA_HASH"
replace_snapshot_object "$SNAPSHOT" \
	"rsync://localhost:8873/rpki/$TEST/ta/ca1.cer" "$CA"
replace_snapshot_object "$SNAPSHOT" \
	"rsync://localhost:8873/rpki/$TEST/ta/ta.mft" "$MANIFEST"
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
