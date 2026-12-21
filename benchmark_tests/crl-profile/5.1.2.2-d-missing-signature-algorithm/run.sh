#!/bin/sh

# ca1.crl omits the mandatory outer CertificateList.signatureAlgorithm.
# The complete ca1 branch must be rejected; ca2 remains valid.
. tools/checks.sh
. rp/$RP.sh
. "$SRCDIR/../common.sh"

crl_mutation_init

# BaRRy always creates mandatory CRL fields. Remove only the outer
# signatureAlgorithm and retain the original TBSCertList and signatureValue.
perl - "$CRL" "$WORK/missing-signature-algorithm.crl" \
	"$WORK/tbs.der" "$WORK/signature.bin" \
	"$WORK/field-check.txt" <<'PERL'
use strict;
use warnings;

my ($input, $output, $tbs_output, $signature_output, $check_output) = @ARGV;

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

my $tbs = $outer[0];
my $signature = content_of($outer[2]);
die "CRL signatureValue has non-zero unused bits\n"
	if !length($signature) || ord(substr($signature, 0, 1)) != 0;
substr($signature, 0, 1, '');
splice @outer, 1, 1;
my $new_crl = sequence(join('', @outer));

my @new_outer = split_tlvs(content_of($new_crl));
die "CertificateList.signatureAlgorithm was not removed\n"
	if @new_outer != 2 || tag_of($new_outer[1]) != 0x03;
my @new_tbs = split_tlvs(content_of($new_outer[0]));
die "TBSCertList.signature was unexpectedly changed\n"
	if !defined algorithm_oid($new_tbs[$signature_index]);

open my $out, '>:raw', $output or die "Cannot open $output: $!\n";
print {$out} $new_crl;
close $out;
open my $tbs_out, '>:raw', $tbs_output
	or die "Cannot open $tbs_output: $!\n";
print {$tbs_out} $tbs;
close $tbs_out;
open my $sig_out, '>:raw', $signature_output
	or die "Cannot open $signature_output: $!\n";
print {$sig_out} $signature;
close $sig_out;
open my $check, '>', $check_output
	or die "Cannot open $check_output: $!\n";
print {$check} "TBSCertList.signature=present\n";
print {$check} "CertificateList.signatureAlgorithm=absent\n";
print {$check} "CertificateList.fieldCount=2\n";
close $check;
PERL
test "$?" -eq 0 || fail "Cannot remove ca1.crl's signatureAlgorithm"

mv "$WORK/missing-signature-algorithm.crl" "$CRL"

openssl asn1parse -inform DER -in "$CRL" > "$WORK/asn1parse.txt" 2>&1 \
	|| fail "Mutated ca1.crl is not valid DER"
openssl x509 -inform DER -in "$CA" -pubkey -noout > "$WORK/ca-public.pem"
openssl dgst -sha256 -verify "$WORK/ca-public.pem" \
	-signature "$WORK/signature.bin" "$WORK/tbs.der" \
	> "$WORK/verify.log" 2>&1 \
	|| fail "ca1.crl's retained signature does not verify"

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
