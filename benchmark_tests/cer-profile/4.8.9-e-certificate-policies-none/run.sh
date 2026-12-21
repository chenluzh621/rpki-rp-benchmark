#!/bin/sh

# ca1.cer has one PolicyInformation with an empty policyIdentifier OID (06 00).
# Preserve one critical CP extension and restore all signatures and hashes.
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
POLICY_OID_HEX=0600

# CP extnValue is not exposed by RD. Reuse the supplied test keys to re-sign
# ca1.cer after replacing only its policyIdentifier and adjusting DER lengths.
unset BARRY_GENERATE_KEYS
run_barry
mkdir -p "$WORK"
cp "$CA" "$WORK/original-ca.cer" || fail "Cannot preserve original ca1.cer"
ORIGINAL_CA_HASH=$(sha256sum "$CA" | cut -d' ' -f1)

perl - "$CA" "$WORK/mutated-ca.cer" "$WORK/tbs.der" "$POLICY_OID_HEX" <<'PERL'
use strict;
use warnings;

my ($input, $output, $tbs_output, $oid_hex) = @ARGV;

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
	return {
		tag => $tag,
		header => $header,
		length => $length,
		total => $header + $length,
		content => $offset + $header,
	};
}

sub split_tlvs {
	my ($data) = @_;
	my @items;
	my $offset = 0;
	while ($offset < length($data)) {
		my $tlv = parse_tlv($data, $offset);
		push @items, substr($data, $offset, $tlv->{total});
		$offset += $tlv->{total};
	}
	die "DER child boundary mismatch\n" if $offset != length($data);
	return @items;
}

sub content_of {
	my ($data) = @_;
	my $tlv = parse_tlv($data, 0);
	die "Trailing data after DER value\n" if $tlv->{total} != length($data);
	return substr($data, $tlv->{content}, $tlv->{length});
}

sub tag_of {
	return parse_tlv($_[0], 0)->{tag};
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

sub make_tlv {
	my ($tag, $content) = @_;
	return chr($tag) . encode_length(length($content)) . $content;
}

my $certificate = read_all($input);
die "Certificate is not a SEQUENCE\n" if tag_of($certificate) != 0x30;
my @certificate_fields = split_tlvs(content_of($certificate));
die "Unexpected Certificate field count\n" if @certificate_fields != 3;

my @tbs_fields = split_tlvs(content_of($certificate_fields[0]));
my $extensions_index = -1;
for my $i (0 .. $#tbs_fields) {
	next if tag_of($tbs_fields[$i]) != 0xa3;
	die "Multiple certificate extension containers\n" if $extensions_index >= 0;
	$extensions_index = $i;
}
die "Certificate extension container not found\n" if $extensions_index < 0;
my @wrapped = split_tlvs(content_of($tbs_fields[$extensions_index]));
die "Malformed Extensions wrapper\n"
	if @wrapped != 1 || tag_of($wrapped[0]) != 0x30;
my @extensions = split_tlvs(content_of($wrapped[0]));

my $cp_oid = pack('H*', '0603551d20');
my @cp_indexes;
for my $i (0 .. $#extensions) {
	my @fields = split_tlvs(content_of($extensions[$i]));
	push @cp_indexes, $i if @fields && $fields[0] eq $cp_oid;
}
die "Expected exactly one Certificate Policies extension\n" if @cp_indexes != 1;
my $cp_index = $cp_indexes[0];
my @fields = split_tlvs(content_of($extensions[$cp_index]));
die "Expected a critical Certificate Policies extension\n"
	if @fields != 3 || $fields[1] ne pack('H*', '0101ff') || tag_of($fields[2]) != 0x04;
my $original_policies = content_of($fields[2]);
die "Expected one v1 policy without qualifiers before mutation\n"
	if $original_policies ne pack('H*', '300c300a06082b06010505070e02');

# Keep one PolicyInformation and its policyIdentifier field. In the empty
# case, the OBJECT IDENTIFIER TLV is deliberately present with zero content.
my $policy_oid = pack('H*', $oid_hex);
my @oid_fields = split_tlvs($policy_oid);
die "Expected exactly one policyIdentifier OBJECT IDENTIFIER TLV\n"
	if @oid_fields != 1 || tag_of($oid_fields[0]) != 0x06;
my $policy_information = make_tlv(0x30, $policy_oid);
my $new_policies = make_tlv(0x30, $policy_information);
$fields[2] = make_tlv(0x04, $new_policies);
$extensions[$cp_index] = make_tlv(0x30, join('', @fields));

my $new_extensions = make_tlv(0x30, join('', @extensions));
$tbs_fields[$extensions_index] = make_tlv(0xa3, $new_extensions);
my $new_tbs = make_tlv(0x30, join('', @tbs_fields));
my $new_certificate = make_tlv(0x30,
	$new_tbs . $certificate_fields[1] . $certificate_fields[2]);
open my $out, '>:raw', $output or die "Cannot open $output: $!\n";
print {$out} $new_certificate;
close $out;
open my $tbs_out, '>:raw', $tbs_output or die "Cannot open $tbs_output: $!\n";
print {$tbs_out} $new_tbs;
close $tbs_out;
PERL
test "$?" -eq 0 || fail "Cannot replace ca1.cer's Certificate Policy OID"

# The existing helper signs the rebuilt TBS and preserves all other fields.
eku_resign_certificate "$WORK/mutated-ca.cer" "$WORK/tbs.der" "$TA" \
	"$WORK/signature.bin" "$WORK/resigned-ca.cer" "$WORK/ta-public.pem"
mv "$WORK/resigned-ca.cer" "$CA"
MUTATED_CA_HASH=$(sha256sum "$CA" | cut -d' ' -f1)
test "$MUTATED_CA_HASH" != "$ORIGINAL_CA_HASH" || fail "ca1.cer did not change"

# Generic DER framing remains valid. The empty policyIdentifier is deliberately
# invalid as an OBJECT IDENTIFIER and must not be repaired by a decoder.
openssl asn1parse -inform DER -in "$CA" \
	> "$WORK/asn1.txt" 2>&1 || fail "Mutated ca1.cer has an unrelated DER error"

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
