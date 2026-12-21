#!/bin/sh

# ca1.crl retains revokedCertificates as an empty SEQUENCE. RFC 5280 requires
# this optional field to be absent when there are no revoked certificates.
. tools/checks.sh
. rp/$RP.sh

BARRY_GENERATE_KEYS=1
run_barry
unset BARRY_GENERATE_KEYS

CRL="sandbox/rsyncd/content/$TEST/ca1/ca1.crl"
WORK="$SANDBOX/crl-check"
mkdir -p "$WORK"

openssl asn1parse -inform DER -in "$CRL" \
	> "$WORK/asn1.txt" 2>&1 || fail "ca1.crl is not valid DER"

perl - "$CRL" "$WORK/field-check.txt" <<'PERL'
use strict;
use warnings;

my ($input, $report) = @ARGV;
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

my @outer = children($crl, 0, 0x30);
die "CertificateList does not have exactly three fields\n" if @outer != 3;
my @tbs = children($crl, $outer[0], 0x30);
die "TBSCertList has too few fields\n" if @tbs < 7;

my ($next_tag) = tlv($crl, $tbs[4]);
die "Expected nextUpdate before revokedCertificates\n"
	if $next_tag != 0x17 && $next_tag != 0x18;
my ($revoked_tag, undef, $revoked_length) = tlv($crl, $tbs[5]);
die "revokedCertificates is not a SEQUENCE\n" if $revoked_tag != 0x30;
die "revokedCertificates is not empty\n" if $revoked_length != 0;
my ($extensions_tag) = tlv($crl, $tbs[6]);
die "revokedCertificates is not immediately before crlExtensions\n"
	if $extensions_tag != 0xa0;

open my $out, '>', $report or die "Cannot open $report: $!\n";
print {$out} "TBSCertList.revokedCertificates=present\n";
print {$out} "TBSCertList.revokedCertificates.entryCount=0\n";
close $out;
PERL
test "$?" -eq 0 || fail "ca1.crl does not contain an empty revokedCertificates"

run_rp

check_vrps \
	"10.2.1.0/24-24 => AS64503" \
	"10.2.2.0/24-24 => AS64504"

check_http_requests \
	"/$TEST/ta.cer 200" \
	"/$TEST/notification.xml 200" \
	"/$TEST/snapshot.xml 200"
check_rsync_requests
