#!/bin/sh

# ca1.crl's issuer contains a valid commonName, but its serialNumber
# AttributeValue is a UTF8String instead of a PrintableString. The ca1 branch
# must be rejected.
. tools/checks.sh
. rp/$RP.sh
. "$SRCDIR/../common.sh"

crl_mutation_init

# BaRRy encodes all Name AttributeValue fields as PrintableString. Locate the
# unique serialNumber OID followed by the sentinel "wrong-type-serial", then
# change only its value tag. Both encodings have the same content length, so
# DER lengths do not change:
#   PrintableString "wrong-type-serial": 13 11 <17 content bytes>
#   UTF8String "wrong-type-serial":      0C 11 <17 content bytes>
perl - "$CRL" "$WORK/utf8-serial.crl" <<'PERL'
use strict;
use warnings;

my ($input, $output) = @ARGV;
open my $fh, '<:raw', $input or die "Cannot open $input: $!\n";
local $/;
my $crl = <$fh>;
close $fh;

my $serial_oid = "\x06\x03\x55\x04\x05";
my $value = "wrong-type-serial";
my $length = chr(length($value));
my $needle = $serial_oid . "\x13" . $length . $value;
my $replacement = $serial_oid . "\x0c" . $length . $value;
my $count = 0;
my $position = -1;
my $search = 0;
while (($search = index($crl, $needle, $search)) >= 0) {
	$count++;
	$position = $search;
	$search++;
}
die "Expected one issuer serialNumber sentinel, found $count\n"
	if $count != 1;
substr($crl, $position, length($needle), $replacement);

open my $out, '>:raw', $output or die "Cannot open $output: $!\n";
print {$out} $crl;
close $out;
PERL
test "$?" -eq 0 \
	|| fail "Cannot change ca1.crl's issuer serialNumber to UTF8String"

extract_tbs_cert_list "$WORK/utf8-serial.crl" "$WORK/tbs.der"
openssl dgst -sha256 -sign "$CRL_KEY" -out "$WORK/signature.bin" \
	"$WORK/tbs.der" || fail "Cannot re-sign ca1.crl"
replace_crl_signature "$WORK/utf8-serial.crl" "$WORK/signature.bin" \
	"$WORK/resigned.crl"
mv "$WORK/resigned.crl" "$CRL"

openssl asn1parse -inform DER -in "$CRL" \
	> "$WORK/asn1.txt" 2>&1 || fail "Mutated ca1.crl is not valid DER"
grep -Fq "OBJECT            :serialNumber" "$WORK/asn1.txt" \
	|| fail "ca1.crl's issuer does not contain serialNumber"
grep -Fq "UTF8STRING        :wrong-type-serial" "$WORK/asn1.txt" \
	|| fail "ca1.crl's issuer serialNumber is not a UTF8String"
openssl x509 -inform DER -in "$CA" -pubkey -noout > "$WORK/ca-public.pem"
openssl dgst -sha256 -verify "$WORK/ca-public.pem" \
	-signature "$WORK/signature.bin" "$WORK/tbs.der" \
	> "$WORK/verify.log" 2>&1 \
	|| fail "The re-signed ca1.crl does not verify"

publish_mutated_crl
run_rp

check_vrps \
	"10.2.1.0/24-24 => AS64503" \
	"10.2.2.0/24-24 => AS64504"

check_http_requests \
	"/$TEST/ta.cer 200" \
	"/$TEST/notification.xml 200" \
	"/$TEST/snapshot.xml 200"
check_rsync_requests
