#!/bin/sh

# ca1.cer lacks the outer signatureAlgorithm field required by Certificate.
# Preserve the complete TBSCertificate, its inner signature field, and signature.
. tools/checks.sh
. rp/$RP.sh
. "$SRCDIR/../../der-decoding/common.sh"

CA="sandbox/rsyncd/content/$TEST/ta/ca1.cer"
TA="sandbox/rsyncd/content/$TEST/ta.cer"
MANIFEST="sandbox/rsyncd/content/$TEST/ta/ta.mft"
SNAPSHOT="sandbox/apache2/content/$TEST/snapshot.xml"
NOTIFICATION="sandbox/apache2/content/$TEST/notification.xml"
WORK="$SANDBOX/certificate-update"

# Existing supplied keys are needed only to re-sign the updated TA manifest.
unset BARRY_GENERATE_KEYS
run_barry
mkdir -p "$WORK"

ORIGINAL_CA_HASH=$(sha256sum "$CA" | cut -d' ' -f1)
# RD cannot omit this mandatory, non-optional field. Delete its entire TLV,
# then update only the outer SEQUENCE length. TBS and signature stay identical.
perl - "$CA" "$WORK" <<'PERL'
use strict;
use warnings;

my ($input, $work) = @ARGV;
open my $fh, '<:raw', $input or die "Cannot open $input: $!\n";
local $/;
my $cert = <$fh>;
close $fh;

sub tlv {
	my ($data, $offset) = @_;
	die "Truncated DER header\n" if $offset + 2 > length($data);
	my $first = ord(substr($data, $offset + 1, 1));
	my ($header, $length);
	if ($first < 128) {
		$header = 2;
		$length = $first;
	} else {
		my $count = $first & 0x7f;
		die "Unsupported DER length\n"
			if $count < 1 || $count > 4 || $offset + 2 + $count > length($data);
		$header = 2 + $count;
		$length = 0;
		for my $i (0 .. $count - 1) {
			$length = ($length << 8) | ord(substr($data, $offset + 2 + $i, 1));
		}
	}
	die "Truncated DER value\n" if $offset + $header + $length > length($data);
	return ($header, $length, $header + $length);
}

sub der_length {
	my ($length) = @_;
	return chr($length) if $length < 128;
	my $hex = sprintf('%x', $length);
	$hex = '0' . $hex if length($hex) % 2;
	my $octets = pack('H*', $hex);
	return chr(0x80 | length($octets)) . $octets;
}

sub write_file {
	my ($path, $data) = @_;
	open my $out, '>:raw', $path or die "Cannot open $path: $!\n";
	print {$out} $data;
	close $out;
}

my ($outer_header, undef, $outer_total) = tlv($cert, 0);
die "Expected one complete Certificate SEQUENCE\n"
	if ord(substr($cert, 0, 1)) != 0x30 || $outer_total != length($cert);
my $tbs_offset = $outer_header;
my ($tbs_header, undef, $tbs_total) = tlv($cert, $tbs_offset);
die "TBSCertificate is not a SEQUENCE\n"
	if ord(substr($cert, $tbs_offset, 1)) != 0x30;
my $alg_offset = $tbs_offset + $tbs_total;
my (undef, undef, $alg_total) = tlv($cert, $alg_offset);
my $algorithm = substr($cert, $alg_offset, $alg_total);
die "Expected SHA-256/RSA AlgorithmIdentifier with NULL parameters\n"
	if $algorithm ne pack('H*', '300d06092a864886f70d01010b0500');

# For a v3 TBSCertificate, skip version and serialNumber to reach signature.
my $inner_offset = $tbs_offset + $tbs_header;
die "Expected v3 version field\n"
	if ord(substr($cert, $inner_offset, 1)) != 0xa0;
for (1 .. 2) {
	my (undef, undef, $total) = tlv($cert, $inner_offset);
	$inner_offset += $total;
}
my (undef, undef, $inner_total) = tlv($cert, $inner_offset);
die "Inner and outer AlgorithmIdentifiers differ before mutation\n"
	if substr($cert, $inner_offset, $inner_total) ne $algorithm;

my $sig_offset = $alg_offset + $alg_total;
my ($sig_header, $sig_length, $sig_total) = tlv($cert, $sig_offset);
die "Expected the final certificate signature BIT STRING\n"
	if ord(substr($cert, $sig_offset, 1)) != 0x03
	|| $sig_length < 2 || $sig_offset + $sig_total != length($cert);
die "Unexpected signature unused-bits value\n"
	if ord(substr($cert, $sig_offset + $sig_header, 1)) != 0;

my $tbs = substr($cert, $tbs_offset, $tbs_total);
my $signature_tlv = substr($cert, $sig_offset, $sig_total);
my $content = $tbs . $signature_tlv;
my $mutated = "\x30" . der_length(length($content)) . $content;
write_file("$work/original-ca.cer", $cert);
write_file("$work/tbs.der", $tbs);
write_file("$work/signature.bin", substr($cert, $sig_offset + $sig_header + 1, $sig_length - 1));
write_file($input, $mutated);
PERL
test "$?" -eq 0 || fail "Cannot remove ca1.cer's outer signatureAlgorithm"

# Generic DER parsing must still succeed; Certificate schema parsing is
# deliberately invalid because one mandatory field is now absent.
openssl asn1parse -inform DER -in "$CA" \
	> "$WORK/asn1.txt" 2>&1 || fail "Mutated ca1.cer has an unrelated DER error"
openssl x509 -inform DER -in "$TA" -pubkey -noout > "$WORK/ta-public.pem"
openssl dgst -sha256 -verify "$WORK/ta-public.pem" \
	-signature "$WORK/signature.bin" "$WORK/tbs.der" \
	> "$WORK/verify.log" 2>&1 \
	|| fail "The unchanged ca1 signature does not verify"

MUTATED_CA_HASH=$(sha256sum "$CA" | cut -d' ' -f1)
# Update the TA manifest and RRDP payloads without restoring the missing field.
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
