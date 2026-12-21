#!/bin/sh

# ca1.crl's AKI keyIdentifier is present but has zero length. The entire ca1
# branch must be rejected.
. tools/checks.sh
. rp/$RP.sh
. "$SRCDIR/../common.sh"

crl_mutation_init

# BaRRy does not accept an empty hexadecimal byte array. Replace the RD
# sentinel with an empty context-specific keyIdentifier ([0], DER 80 00),
# rebuilding every enclosing TLV so all DER length fields remain consistent.
perl - "$CRL" "$WORK/empty-aki.crl" <<'PERL'
use strict;
use warnings;

my ($input, $output) = @ARGV;
open my $fh, '<:raw', $input or die "Cannot open $input: $!\n";
local $/;
my $crl = <$fh>;
close $fh;

sub tlv {
	my ($data, $offset) = @_;
	die "Truncated DER tag\n" if $offset + 2 > length($data);
	my $tag = ord(substr($data, $offset, 1));
	my $first = ord(substr($data, $offset + 1, 1));
	my ($header, $length);
	if ($first < 128) {
		$header = 2;
		$length = $first;
	} else {
		my $count = $first & 0x7f;
		die "Unsupported DER length\n" if $count < 1 || $count > 4;
		die "Truncated DER length\n"
			if $offset + 2 + $count > length($data);
		$header = 2 + $count;
		$length = 0;
		for my $i (0 .. $count - 1) {
			$length = ($length << 8) |
				ord(substr($data, $offset + 2 + $i, 1));
		}
	}
	die "Truncated DER value\n"
		if $offset + $header + $length > length($data);
	return ($tag, $header, $length, $header + $length);
}

sub children {
	my ($data, $offset, $wanted_tag) = @_;
	my ($tag, $header, $length, undef) = tlv($data, $offset);
	die sprintf("Expected tag 0x%02x, found 0x%02x\n", $wanted_tag, $tag)
		if $tag != $wanted_tag;
	my $at = $offset + $header;
	my $end = $at + $length;
	my @result;
	while ($at < $end) {
		my (undef, undef, undef, $total) = tlv($data, $at);
		push @result, $at;
		$at += $total;
	}
	die "DER child extends past its parent\n" if $at != $end;
	return @result;
}

sub der_length {
	my ($length) = @_;
	return chr($length) if $length < 128;
	my $encoded = '';
	while ($length > 0) {
		$encoded = chr($length & 0xff) . $encoded;
		$length >>= 8;
	}
	return chr(0x80 | length($encoded)) . $encoded;
}

sub encoded_tlv {
	my ($tag, $content) = @_;
	return chr($tag) . der_length(length($content)) . $content;
}

sub replace_child {
	my ($data, $parent_offset, $child_offset, $replacement) = @_;
	my ($parent_tag, $parent_header, $parent_length, undef) =
		tlv($data, $parent_offset);
	my (undef, undef, undef, $child_total) = tlv($data, $child_offset);
	my $content_start = $parent_offset + $parent_header;
	my $content_end = $content_start + $parent_length;
	my $content = substr($data, $content_start,
		$child_offset - $content_start)
		. $replacement
		. substr($data, $child_offset + $child_total,
			$content_end - $child_offset - $child_total);
	return encoded_tlv($parent_tag, $content);
}

my @outer = children($crl, 0, 0x30);
die "CertificateList does not contain three fields\n" if @outer != 3;
my $tbs_offset = $outer[0];
my @tbs = children($crl, $tbs_offset, 0x30);
my @wrappers = grep { (tlv($crl, $_))[0] == 0xa0 } @tbs;
die "Expected one CRL extensions wrapper, found " . scalar(@wrappers) . "\n"
	if @wrappers != 1;
my $wrapper_offset = $wrappers[0];
my @wrapper = children($crl, $wrapper_offset, 0xa0);
die "CRL extensions wrapper does not contain one SEQUENCE\n"
	if @wrapper != 1;
my $extensions_offset = $wrapper[0];
my @extensions = children($crl, $extensions_offset, 0x30);

my $aki_oid = "\x06\x03\x55\x1d\x23";
my @aki_extensions;
for my $extension_offset (@extensions) {
	my @fields = children($crl, $extension_offset, 0x30);
	my (undef, undef, undef, $oid_total) = tlv($crl, $fields[0]);
	push @aki_extensions, $extension_offset
		if substr($crl, $fields[0], $oid_total) eq $aki_oid;
}
die "Expected one AKI extension, found " . scalar(@aki_extensions) . "\n"
	if @aki_extensions != 1;
my $extension_offset = $aki_extensions[0];
my (undef, undef, undef, $extension_total) = tlv($crl, $extension_offset);
my $extension = substr($crl, $extension_offset, $extension_total);
my @extension_fields = children($extension, 0, 0x30);
my @octets = grep { (tlv($extension, $_))[0] == 0x04 } @extension_fields;
die "AKI extension does not contain one extnValue OCTET STRING\n"
	if @octets != 1;
my $octet_offset = $octets[0];
my (undef, $octet_header, $octet_length, undef) =
	tlv($extension, $octet_offset);
my $aki = substr($extension, $octet_offset + $octet_header, $octet_length);
my @aki_fields = children($aki, 0, 0x30);
my @key_ids = grep { (tlv($aki, $_))[0] == 0x80 } @aki_fields;
die "Expected one AKI keyIdentifier, found " . scalar(@key_ids) . "\n"
	if @key_ids != 1;
my $key_id_offset = $key_ids[0];
my (undef, $key_header, $key_length, undef) = tlv($aki, $key_id_offset);
my $sentinel = pack('H*', '000102030405060708090a0b0c0d0e0f10111213');
die "AKI keyIdentifier is not the expected 20-byte sentinel\n"
	if $key_length != length($sentinel)
	|| substr($aki, $key_id_offset + $key_header, $key_length) ne $sentinel;

my $new_aki = replace_child($aki, 0, $key_id_offset, "\x80\x00");
my $new_octet = encoded_tlv(0x04, $new_aki);
my $new_extension = replace_child($extension, 0, $octet_offset, $new_octet);

my (undef, undef, undef, $extensions_total) =
	tlv($crl, $extensions_offset);
my $extensions_der = substr($crl, $extensions_offset, $extensions_total);
my $new_extensions = replace_child($extensions_der, 0,
	$extension_offset - $extensions_offset, $new_extension);

my (undef, undef, undef, $wrapper_total) = tlv($crl, $wrapper_offset);
my $wrapper_der = substr($crl, $wrapper_offset, $wrapper_total);
my $new_wrapper = replace_child($wrapper_der, 0,
	$extensions_offset - $wrapper_offset, $new_extensions);

my (undef, undef, undef, $tbs_total) = tlv($crl, $tbs_offset);
my $tbs_der = substr($crl, $tbs_offset, $tbs_total);
my $new_tbs = replace_child($tbs_der, 0,
	$wrapper_offset - $tbs_offset, $new_wrapper);
my $new_crl = replace_child($crl, 0, $tbs_offset, $new_tbs);

open my $out, '>:raw', $output or die "Cannot open $output: $!\n";
print {$out} $new_crl;
close $out;
PERL
test "$?" -eq 0 || fail "Cannot empty ca1.crl's AKI keyIdentifier"

extract_tbs_cert_list "$WORK/empty-aki.crl" "$WORK/tbs.der"
openssl dgst -sha256 -sign "$CRL_KEY" -out "$WORK/signature.bin" \
	"$WORK/tbs.der" || fail "Cannot re-sign ca1.crl"
replace_crl_signature "$WORK/empty-aki.crl" "$WORK/signature.bin" \
	"$WORK/resigned.crl"
mv "$WORK/resigned.crl" "$CRL"

openssl asn1parse -inform DER -in "$CRL" > "$WORK/asn1parse.txt" 2>&1 \
	|| fail "Mutated ca1.crl is not valid DER"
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
