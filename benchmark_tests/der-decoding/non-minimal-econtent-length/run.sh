#!/bin/sh

# Verify that a CMS eContent OCTET STRING using a non-minimal long-form
# length is rejected, while the other objects at the publication point remain
# valid. ITU-T X.690 10.1 requires short form for lengths below 128.
. tools/checks.sh
. rp/$RP.sh
. "$SRCDIR/../common.sh"

ROA="sandbox/rsyncd/content/$TEST/ca1/roa1-1.roa"
MANIFEST="sandbox/rsyncd/content/$TEST/ca1/ca1.mft"
SNAPSHOT="sandbox/apache2/content/$TEST/snapshot.xml"
NOTIFICATION="sandbox/apache2/content/$TEST/notification.xml"
MUTATED_ROA="$SANDBOX/roa1-1.mutated"
ORIGINAL_ECONTENT="$SANDBOX/original-econtent.der"
MUTATED_ECONTENT="$SANDBOX/mutated-econtent.der"

# Reuse the valid baseline RD and deterministic test key pool.
unset BARRY_GENERATE_KEYS
run_barry "../../baseline/rd"

ORIGINAL_ROA_HASH=$(sha256sum "$ROA" | cut -d' ' -f1)
ORIGINAL_ROA_SIZE=$(wc -c < "$ROA")

# Follow the CMS schema to the exact field instead of searching for an octet
# pattern. Rebuild only the TLVs on that path because the extra length octet
# increases every enclosing content length by one.
perl - "$ROA" "$MUTATED_ROA" \
	"$ORIGINAL_ECONTENT" "$MUTATED_ECONTENT" <<'PERL'
use strict;
use warnings;

my ($input_path, $output_path, $original_content_path,
	$mutated_content_path) = @ARGV;

sub read_all {
	my ($path) = @_;
	open my $fh, '<:raw', $path or die "Cannot open $path: $!\n";
	local $/;
	my $data = <$fh>;
	close $fh;
	return $data;
}

sub write_all {
	my ($path, $data) = @_;
	open my $fh, '>:raw', $path or die "Cannot open $path: $!\n";
	print {$fh} $data;
	close $fh;
}

sub parse_tlv {
	my ($data, $offset, $label) = @_;
	my $size = length($data);
	die "$label is missing its tag or length\n" if $offset + 2 > $size;

	my $tag = ord(substr($data, $offset, 1));
	my $first = ord(substr($data, $offset + 1, 1));
	my ($length_octets, $header, $length);
	if (($first & 0x80) == 0) {
		$length_octets = 0;
		$header = 2;
		$length = $first;
	} else {
		$length_octets = $first & 0x7f;
		die "$label uses an indefinite or unsupported length\n"
			if $length_octets == 0 || $length_octets > 4;
		die "$label ends inside its length field\n"
			if $offset + 2 + $length_octets > $size;
		$header = 2 + $length_octets;
		$length = 0;
		for my $byte (unpack('C*',
			substr($data, $offset + 2, $length_octets))) {
			$length = ($length << 8) | $byte;
		}
	}

	my $content_offset = $offset + $header;
	my $end = $content_offset + $length;
	die "$label content exceeds its enclosing data\n" if $end > $size;
	return {
		tag => $tag,
		offset => $offset,
		length_offset => $offset + 1,
		length_octets => $length_octets,
		header => $header,
		length => $length,
		content_offset => $content_offset,
		end => $end,
		total => $header + $length,
	};
}

sub expect_tag {
	my ($tlv, $tag, $label) = @_;
	die sprintf("%s has tag 0x%02x, expected 0x%02x\n",
		$label, $tlv->{tag}, $tag) if $tlv->{tag} != $tag;
}

sub expect_only_child {
	my ($parent, $child, $label) = @_;
	die "$label contains trailing data\n" if $child->{end} != $parent->{end};
}

sub locate_econtent {
	my ($data) = @_;
	my $outer = parse_tlv($data, 0, 'ContentInfo');
	expect_tag($outer, 0x30, 'ContentInfo');
	die "ContentInfo does not span the complete ROA\n"
		if $outer->{end} != length($data);

	my $content_type = parse_tlv($data, $outer->{content_offset},
		'ContentInfo.contentType');
	expect_tag($content_type, 0x06, 'ContentInfo.contentType');
	my $signed_data_oid = pack('H*', '2a864886f70d010702');
	die "ContentInfo is not signedData\n"
		if substr($data, $content_type->{content_offset},
			$content_type->{length}) ne $signed_data_oid;

	my $content = parse_tlv($data, $content_type->{end},
		'ContentInfo.content');
	expect_tag($content, 0xa0, 'ContentInfo.content');
	expect_only_child($outer, $content, 'ContentInfo');

	my $signed_data = parse_tlv($data, $content->{content_offset},
		'SignedData');
	expect_tag($signed_data, 0x30, 'SignedData');
	expect_only_child($content, $signed_data, 'ContentInfo.content');

	my $version = parse_tlv($data, $signed_data->{content_offset},
		'SignedData.version');
	expect_tag($version, 0x02, 'SignedData.version');
	my $digest_algorithms = parse_tlv($data, $version->{end},
		'SignedData.digestAlgorithms');
	expect_tag($digest_algorithms, 0x31, 'SignedData.digestAlgorithms');
	my $encap = parse_tlv($data, $digest_algorithms->{end},
		'SignedData.encapContentInfo');
	expect_tag($encap, 0x30, 'SignedData.encapContentInfo');

	my $econtent_type = parse_tlv($data, $encap->{content_offset},
		'EncapsulatedContentInfo.eContentType');
	expect_tag($econtent_type, 0x06,
		'EncapsulatedContentInfo.eContentType');
	my $roa_oid = pack('H*', '2a864886f70d0109100118');
	die "eContentType is not id-ct-routeOriginAuthz\n"
		if substr($data, $econtent_type->{content_offset},
			$econtent_type->{length}) ne $roa_oid;

	my $explicit = parse_tlv($data, $econtent_type->{end},
		'EncapsulatedContentInfo.eContent');
	expect_tag($explicit, 0xa0, 'EncapsulatedContentInfo.eContent');
	expect_only_child($encap, $explicit, 'EncapsulatedContentInfo');

	my $octets = parse_tlv($data, $explicit->{content_offset},
		'EncapsulatedContentInfo.eContent OCTET STRING');
	expect_tag($octets, 0x04,
		'EncapsulatedContentInfo.eContent OCTET STRING');
	expect_only_child($explicit, $octets,
		'EncapsulatedContentInfo.eContent');

	return {
		outer => $outer,
		content_type => $content_type,
		content => $content,
		signed_data => $signed_data,
		encap => $encap,
		econtent_type => $econtent_type,
		explicit => $explicit,
		octets => $octets,
	};
}

sub encode_length {
	my ($length) = @_;
	return pack('C', $length) if $length < 128;
	my @bytes;
	for (my $value = $length; $value > 0; $value >>= 8) {
		unshift @bytes, $value & 0xff;
	}
	return pack('C*', 0x80 | scalar(@bytes), @bytes);
}

sub encode_tlv {
	my ($tag, $content) = @_;
	return pack('C', $tag) . encode_length(length($content)) . $content;
}

my $roa = read_all($input_path);
my $located = locate_econtent($roa);
my $octets = $located->{octets};
die "Baseline eContent is not short enough for this test\n"
	if $octets->{length} >= 128;
die "Baseline eContent length is not encoded in short form\n"
	if $octets->{length_octets} != 0;

my $original_content = substr($roa, $octets->{content_offset},
	$octets->{length});
write_all($original_content_path, $original_content);

# This is the one deliberately non-DER encoding: 0x81 followed by a length
# below 128. The OCTET STRING payload itself is copied without modification.
my $mutated_octets = "\x04\x81" . pack('C', $octets->{length})
	. $original_content;
my $mutated_explicit = encode_tlv(0xa0, $mutated_octets);
my $econtent_type = $located->{econtent_type};
my $econtent_type_tlv = substr($roa, $econtent_type->{offset},
	$econtent_type->{total});
my $mutated_encap = encode_tlv(0x30,
	$econtent_type_tlv . $mutated_explicit);

my $signed_data = $located->{signed_data};
my $encap = $located->{encap};
my $signed_prefix = substr($roa, $signed_data->{content_offset},
	$encap->{offset} - $signed_data->{content_offset});
my $signed_suffix = substr($roa, $encap->{end},
	$signed_data->{end} - $encap->{end});
my $mutated_signed_data = encode_tlv(0x30,
	$signed_prefix . $mutated_encap . $signed_suffix);
my $mutated_content = encode_tlv(0xa0, $mutated_signed_data);

my $content_type = $located->{content_type};
my $content_type_tlv = substr($roa, $content_type->{offset},
	$content_type->{total});
my $mutated_roa = encode_tlv(0x30,
	$content_type_tlv . $mutated_content);

# Parse the result through the same schema path and assert the intended
# defect and payload preservation before publishing it.
my $mutated_location = locate_econtent($mutated_roa);
my $mutated_octet_tlv = $mutated_location->{octets};
die "Mutated eContent does not use a one-octet long form\n"
	if $mutated_octet_tlv->{length_octets} != 1;
die "Mutated eContent long form does not start with 0x81\n"
	if ord(substr($mutated_roa,
		$mutated_octet_tlv->{length_offset}, 1)) != 0x81;
die "Mutated eContent no longer has a length below 128\n"
	if $mutated_octet_tlv->{length} >= 128;
my $mutated_payload = substr($mutated_roa,
	$mutated_octet_tlv->{content_offset}, $mutated_octet_tlv->{length});
die "Mutation changed the eContent payload\n"
	if $mutated_payload ne $original_content;
die "Mutation did not add exactly one length octet\n"
	if length($mutated_roa) != length($roa) + 1;

write_all($mutated_content_path, $mutated_payload);
write_all($output_path, $mutated_roa);
PERL
test "$?" -eq 0 || fail "Cannot create a non-minimal eContent length"

test "$(wc -c < "$MUTATED_ROA")" -eq "$((ORIGINAL_ROA_SIZE + 1))" \
	|| fail "The mutation did not add exactly one length octet"
cmp -s "$ORIGINAL_ECONTENT" "$MUTATED_ECONTENT" \
	|| fail "The mutation changed the eContent payload"

# OpenSSL accepts this BER-compatible encoding. Successful CMS verification
# proves that the signed payload and signature were not damaged by the test.
openssl cms -verify -binary -inform DER -in "$MUTATED_ROA" -noverify \
	-out "$SANDBOX/verified-econtent.der" \
	> "$SANDBOX/cms-verify.log" 2>&1 \
	|| fail "The mutated ROA has an unrelated CMS signature error"
cmp -s "$ORIGINAL_ECONTENT" "$SANDBOX/verified-econtent.der" \
	|| fail "CMS verification extracted unexpected eContent"

mv "$MUTATED_ROA" "$ROA"
MUTATED_ROA_HASH=$(sha256sum "$ROA" | cut -d' ' -f1)

# Keep the manifest and RRDP metadata consistent so DER enforcement is the
# only reason to reject this otherwise intact signed object.
rehash_and_resign_manifest \
	"$MANIFEST" "$ORIGINAL_ROA_HASH" "$MUTATED_ROA_HASH"
replace_snapshot_object "$SNAPSHOT" \
	"rsync://localhost:8873/rpki/$TEST/ca1/roa1-1.roa" "$ROA"
replace_snapshot_object "$SNAPSHOT" \
	"rsync://localhost:8873/rpki/$TEST/ca1/ca1.mft" "$MANIFEST"
realign_snapshot_hash "$SNAPSHOT" "$NOTIFICATION"

# A single RP invocation performs Cold Start Validation against the already
# mutated snapshot.
run_rp

# Only the VRP contributed by roa1-1.roa must disappear.
check_vrps \
	"10.1.2.0/24-24 => AS64502" \
	"10.2.1.0/24-24 => AS64503" \
	"10.2.2.0/24-24 => AS64504"

check_http_requests \
	"/$TEST/ta.cer 200" \
	"/$TEST/notification.xml 200" \
	"/$TEST/snapshot.xml 200"
check_rsync_requests
