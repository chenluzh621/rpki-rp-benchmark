#!/bin/sh

# Change only ca1.cer's IPv6 AFI from 0002 to 0003, retaining the two-byte
# addressFamily length and ascending AFI order (0001, 0003).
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

# Existing signing helpers need the stable test private keys.
unset BARRY_GENERATE_KEYS
run_barry
mkdir -p "$WORK"

ORIGINAL_CA_HASH=$(sha256sum "$CA" | cut -d' ' -f1)
perl - "$CA" "$WORK/mutated-ca.cer" "$WORK/tbs.der" <<'PERL'
use strict;
use warnings;

my ($input, $output, $tbs_output) = @ARGV;
open my $fh, '<:raw', $input or die "Cannot open $input: $!\n";
local $/;
my $cert = <$fh>;
close $fh;

sub tlv {
	my ($offset) = @_;
	die "Truncated DER header\n" if $offset + 2 > length($cert);
	my $tag = ord(substr($cert, $offset, 1));
	my $length = ord(substr($cert, $offset + 1, 1));
	my $start = $offset + 2;
	if ($length & 0x80) {
		my $count = $length & 0x7f;
		die "Unsupported DER length\n" if $count < 1 || $count > 4;
		die "Truncated DER length\n" if $start + $count > length($cert);
		$length = 0;
		for (1 .. $count) {
			$length = ($length << 8) | ord(substr($cert, $start++, 1));
		}
	}
	my $end = $start + $length;
	die "Truncated DER value\n" if $end > length($cert);
	return ($tag, $start, $end);
}

sub children {
	my ($offset, $expected_tag) = @_;
	my ($tag, $start, $end) = tlv($offset);
	die "Unexpected DER tag\n" if $tag != $expected_tag;
	my @offsets;
	while ($start < $end) {
		push @offsets, $start;
		(undef, undef, $start) = tlv($start);
	}
	die "DER child boundary mismatch\n" if $start != $end;
	return @offsets;
}

my @certificate = children(0, 0x30);
die "Unexpected Certificate field count\n" if @certificate != 3;
my @tbs = children($certificate[0], 0x30);
my @containers = grep { (tlv($_))[0] == 0xa3 } @tbs;
die "Expected one Extensions container\n" if @containers != 1;
my @wrapped = children($containers[0], 0xa3);
die "Malformed Extensions wrapper\n" if @wrapped != 1;

my $changed = 0;
for my $extension (children($wrapped[0], 0x30)) {
	my @fields = children($extension, 0x30);
	my ($oid_tag, $oid_start, $oid_end) = tlv($fields[0]);
	next unless $oid_tag == 0x06
	    && substr($cert, $oid_start, $oid_end - $oid_start)
	        eq pack('H*', '2b06010505070107');
	die "IP extension must remain critical\n"
	    unless @fields == 3
	    && substr($cert, $fields[1], $fields[2] - $fields[1]) eq "\x01\x01\xff";
	my ($value_tag, $value_start, $value_end) = tlv($fields[2]);
	die "IP extnValue is not an OCTET STRING\n" if $value_tag != 0x04;
	die "Trailing IP extnValue data\n" if (tlv($value_start))[2] != $value_end;
	my @families = children($value_start, 0x30);
	die "Expected IPv4 and IPv6 resource families\n" if @families != 2;
	for my $i (0 .. $#families) {
		my @family = children($families[$i], 0x30);
		die "Malformed IPAddressFamily\n" if @family != 2;
		my ($tag, $start, $end) = tlv($family[0]);
		die "Unexpected addressFamily\n" unless $tag == 0x04
		    && substr($cert, $start, $end - $start) eq pack('n', $i + 1);
		next if $i == 0;
		# Equal-length replacement: only the low AFI octet changes.
		substr($cert, $start + 1, 1, "\x03");
		$changed++;
	}
}
die "Expected exactly one AFI replacement\n" if $changed != 1;

open my $out, '>:raw', $output or die "Cannot open $output: $!\n";
print {$out} $cert;
close $out;
open my $tbs_out, '>:raw', $tbs_output
	    or die "Cannot open $tbs_output: $!\n";
print {$tbs_out} substr($cert, $certificate[0],
    $certificate[1] - $certificate[0]);
close $tbs_out;
PERL
test "$?" -eq 0 || fail "Cannot set ca1.cer's AFI to 0003"

# The shared helper can re-sign any certificate with its original issuer.
eku_resign_certificate "$WORK/mutated-ca.cer" "$WORK/tbs.der" "$TA" \
	"$WORK/signature.bin" "$WORK/resigned-ca.cer" "$WORK/ta-public.pem"
mv "$WORK/resigned-ca.cer" "$CA"
MUTATED_CA_HASH=$(sha256sum "$CA" | cut -d' ' -f1)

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
