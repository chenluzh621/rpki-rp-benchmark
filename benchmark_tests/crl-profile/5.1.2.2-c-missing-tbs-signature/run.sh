#!/bin/sh

# ca1.crl omits the mandatory TBSCertList.signature AlgorithmIdentifier.
# The complete ca1 branch must be rejected; ca2 remains valid.
. tools/checks.sh
. rp/$RP.sh
. "$SRCDIR/../common.sh"

crl_mutation_init

# BaRRy always creates mandatory CRL fields. Remove only the inner signature
# AlgorithmIdentifier and rebuild the enclosing DER lengths.
perl - "$CRL" "$WORK/missing-tbs-signature.crl" \
	"$WORK/field-check.txt" <<'PERL'
use strict;
use warnings;

my ($input, $output, $check_output) = @ARGV;

sub read_all {
	my ($path) = @_;
	open my $fh, '<:raw', $path or die "Cannot open $path: $!\n";
	local $/;
	my $data = <$fh>;
	close $fh;
	return $data;
}

sub parse_tlv {
	my ($data, $offset) = @_;
	die "Truncated DER tag\n" if $offset + 2 > length($data);
	my $tag = ord(substr($data, $offset, 1));
	my $first = ord(substr($data, $offset + 1, 1));
	my ($header, $length);
	if ($first < 128) {
		($header, $length) = (2, $first);
	} else {
		my $count = $first & 0x7f;
		die "Unsupported DER length\n" if $count < 1 || $count > 4;
		die "Truncated DER length\n"
			if $offset + 2 + $count > length($data);
		$header = 2 + $count;
		$length = 0;
		for my $i (0 .. $count - 1) {
			$length = ($length << 8)
			    | ord(substr($data, $offset + 2 + $i, 1));
		}
	}
	die "Truncated DER value\n"
		if $offset + $header + $length > length($data);
	return ($tag, $header, $length, $header + $length);
}

sub content_of {
	my ($data) = @_;
	my (undef, $header, $length, $total) = parse_tlv($data, 0);
	die "Trailing DER data\n" if $total != length($data);
	return substr($data, $header, $length);
}

sub split_tlvs {
	my ($data) = @_;
	my @items;
	my $offset = 0;
	while ($offset < length($data)) {
		my (undef, undef, undef, $total) = parse_tlv($data, $offset);
		push @items, substr($data, $offset, $total);
		$offset += $total;
	}
	die "DER child boundary mismatch\n" if $offset != length($data);
	return @items;
}

sub tag_of {
	return (parse_tlv($_[0], 0))[0];
}

sub encode_length {
	my ($length) = @_;
	return chr($length) if $length < 128;
	my $encoded = '';
	while ($length) {
		$encoded = chr($length & 0xff) . $encoded;
		$length >>= 8;
	}
	return chr(0x80 | length($encoded)) . $encoded;
}

sub sequence {
	my ($content) = @_;
	return "\x30" . encode_length(length($content)) . $content;
}

sub algorithm_oid {
	my ($algorithm) = @_;
	return undef if tag_of($algorithm) != 0x30;
	my @fields = split_tlvs(content_of($algorithm));
	return undef if !@fields || tag_of($fields[0]) != 0x06;
	return $fields[0];
}

my $crl = read_all($input);
die "CertificateList is not a SEQUENCE\n" if tag_of($crl) != 0x30;
my @outer = split_tlvs(content_of($crl));
die "CertificateList does not contain three fields\n" if @outer != 3;
die "Outer signatureAlgorithm is malformed\n"
	if !defined algorithm_oid($outer[1]);
die "CRL signatureValue is not a BIT STRING\n" if tag_of($outer[2]) != 0x03;

my @tbs = split_tlvs(content_of($outer[0]));
my $signature_index = tag_of($tbs[0]) == 0x02 ? 1 : 0;
die "TBSCertList.signature is malformed\n"
	if $signature_index >= @tbs
	|| !defined algorithm_oid($tbs[$signature_index]);

splice @tbs, $signature_index, 1;
$outer[0] = sequence(join('', @tbs));
my $new_crl = sequence(join('', @outer));

my @new_outer = split_tlvs(content_of($new_crl));
my @new_tbs = split_tlvs(content_of($new_outer[0]));
die "TBSCertList.signature was not removed\n"
	if defined algorithm_oid($new_tbs[$signature_index]);
die "Outer signatureAlgorithm was unexpectedly changed\n"
	if !defined algorithm_oid($new_outer[1]);

open my $out, '>:raw', $output or die "Cannot open $output: $!\n";
print {$out} $new_crl;
close $out;
open my $check, '>', $check_output
	or die "Cannot open $check_output: $!\n";
print {$check} "TBSCertList.signature=absent\n";
print {$check} "CertificateList.signatureAlgorithm=present\n";
close $check;
PERL
test "$?" -eq 0 || fail "Cannot remove ca1.crl's TBSCertList.signature"

# The TBS bytes changed, so install a fresh SHA-256/RSA signature while
# leaving the deliberately missing AlgorithmIdentifier absent.
extract_tbs_cert_list "$WORK/missing-tbs-signature.crl" "$WORK/tbs.der"
openssl dgst -sha256 -sign "$CRL_KEY" -out "$WORK/signature.bin" \
	"$WORK/tbs.der" || fail "Cannot re-sign ca1.crl"
replace_crl_signature "$WORK/missing-tbs-signature.crl" \
	"$WORK/signature.bin" "$WORK/resigned.crl"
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
