#!/bin/sh

# Remove EncapsulatedContentInfo.eContent from roa1-1.roa. Keep the original
# eContentType, certificates, signed attributes and signature unchanged.
. tools/checks.sh
. rp/$RP.sh
. "$SRCDIR/../../cms-signature/common.sh"

# BaRRy's default message-digest generation needs eContent. Generate a valid
# repository first, then remove only the explicit [0] eContent field.
prepare_valid_roa

perl - "$ROA" "$CMS_WORK/original-content.der" <<'PERL'
use strict;
use warnings;

my ($path, $content_path) = @ARGV;

sub read_all {
	my ($file) = @_;
	open my $input, '<:raw', $file or die "Cannot open $file: $!\n";
	local $/;
	my $data = <$input>;
	close $input;
	return $data;
}

sub write_all {
	my ($file, $data) = @_;
	open my $output, '>:raw', $file or die "Cannot write $file: $!\n";
	print {$output} $data;
	close $output or die "Cannot close $file: $!\n";
}

sub der_length {
	my ($length) = @_;
	return chr($length) if $length < 0x80;
	my $encoded = '';
	while ($length) {
		$encoded = chr($length & 0xff) . $encoded;
		$length >>= 8;
	}
	return chr(0x80 | length($encoded)) . $encoded;
}

sub tlv {
	my ($tag, $value) = @_;
	return chr($tag) . der_length(length($value)) . $value;
}

sub parse_one {
	my ($data, $offset) = @_;
	die "Missing DER tag at offset $offset\n" if $offset >= length($data);
	my $start = $offset;
	my $tag = ord(substr($data, $offset++, 1));
	die "High-tag-number DER is not supported\n" if ($tag & 0x1f) == 0x1f;
	die "Missing DER length at offset $offset\n" if $offset >= length($data);
	my $first = ord(substr($data, $offset++, 1));
	my $length;
	if (($first & 0x80) == 0) {
		$length = $first;
	} else {
		my $octets = $first & 0x7f;
		die "Indefinite or oversized DER length\n"
			if $octets == 0 || $octets > 4 || $offset + $octets > length($data);
		$length = 0;
		for (1 .. $octets) {
			$length = ($length << 8) | ord(substr($data, $offset++, 1));
		}
	}
	die "DER value overruns its container\n" if $offset + $length > length($data);
	my $end = $offset + $length;
	return {
		tag => $tag,
		value => substr($data, $offset, $length),
		full => substr($data, $start, $end - $start),
		end => $end,
	};
}

sub parse_all {
	my ($data) = @_;
	my @values;
	my $offset = 0;
	while ($offset < length($data)) {
		my $value = parse_one($data, $offset);
		push @values, $value;
		$offset = $value->{end};
	}
	return @values;
}

sub decode_signed_data {
	my ($cms) = @_;
	my $content_info = parse_one($cms, 0);
	die "ContentInfo is not one complete SEQUENCE\n"
		if $content_info->{tag} != 0x30 || $content_info->{end} != length($cms);
	my @content_info_fields = parse_all($content_info->{value});
	die "Unexpected ContentInfo field layout\n"
		if @content_info_fields != 2 || $content_info_fields[0]->{tag} != 0x06
		|| $content_info_fields[1]->{tag} != 0xa0;
	my $signed_data = parse_one($content_info_fields[1]->{value}, 0);
	die "SignedData is not one complete SEQUENCE\n"
		if $signed_data->{tag} != 0x30
		|| $signed_data->{end} != length($content_info_fields[1]->{value});
	return ($content_info_fields[0]->{full}, parse_all($signed_data->{value}));
}

my ($content_type, @fields) = decode_signed_data(read_all($path));
die "Unexpected baseline SignedData layout\n"
	if @fields != 5 || $fields[0]->{tag} != 0x02
	|| $fields[1]->{tag} != 0x31 || $fields[2]->{tag} != 0x30
	|| $fields[3]->{tag} != 0xa0 || $fields[4]->{tag} != 0x31;
my @encap_fields = parse_all($fields[2]->{value});
die "Expected eContentType and explicit [0] eContent\n"
	if @encap_fields != 2 || $encap_fields[0]->{tag} != 0x06
	|| $encap_fields[1]->{tag} != 0xa0;
my @content = parse_all($encap_fields[1]->{value});
die "Expected one original eContent OCTET STRING\n"
	if @content != 1 || $content[0]->{tag} != 0x04
	|| $content[0]->{value} ne read_all($content_path);

# Omit the entire eContent field, rather than retaining an empty OCTET STRING.
# Rebuild the enclosing DER lengths and copy every unrelated field verbatim.
my @mutated_fields = map { $_->{full} } @fields;
$mutated_fields[2] = tlv(0x30, $encap_fields[0]->{full});
my $mutated = tlv(0x30, $content_type
	. tlv(0xa0, tlv(0x30, join('', @mutated_fields))));

my ($check_type, @check_fields) = decode_signed_data($mutated);
die "Unexpected mutated SignedData layout\n"
	if $check_type ne $content_type || @check_fields != @fields;
for my $index (0, 1, 3, 4) {
	die "Unexpected change outside encapContentInfo at field $index\n"
		if $check_fields[$index]->{full} ne $fields[$index]->{full};
}
my @check_encap = parse_all($check_fields[2]->{value});
die "eContent remains present or eContentType changed\n"
	if @check_encap != 1 || $check_encap[0]->{full} ne $encap_fields[0]->{full};

write_all($path, $mutated);
PERL
test "$?" -eq 0 || fail "Cannot remove EncapsulatedContentInfo.eContent"

openssl asn1parse -inform DER -in "$ROA" \
	> "$CMS_WORK/missing-econtent-asn1.txt" 2>&1 \
	|| fail "The missing-eContent ROA is not valid DER"

# Generic CMS permits external signatures (RFC 5652, Section 5.2). Supply the
# saved payload only for this construction check; it is not published to RPs.
openssl cms -verify -binary -inform DER -in "$ROA" -noverify \
	-content "$CMS_WORK/original-content.der" \
	-out "$CMS_WORK/detached-content.der" \
	> "$CMS_WORK/detached-verify.log" 2>&1 \
	|| fail "The original CMS signature no longer verifies with its payload"
cmp -s "$CMS_WORK/original-content.der" "$CMS_WORK/detached-content.der" \
	|| fail "Detached verification returned unexpected ROA content"

publish_mutated_roa
run_rp
check_only_target_roa_rejected
