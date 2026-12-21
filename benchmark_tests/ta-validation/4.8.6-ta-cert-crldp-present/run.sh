#!/bin/sh

# Add CRLDP only to the self-signed TA; a conforming RP must reject the TA.
. tools/checks.sh
. rp/$RP.sh

crldp_add_to_self_signed_ta() {
	CRLDP_TA_RSYNC="sandbox/rsyncd/content/$TEST/ta.cer"
	CRLDP_TA_HTTP="sandbox/apache2/content/$TEST/ta.cer"
	CRLDP_SOURCE_CA="sandbox/rsyncd/content/$TEST/ta/ca1.cer"
	CRLDP_WORK="$SANDBOX/certificate-update"
	CRLDP_URI="rsync://localhost:8873/rpki/$TEST/ta/ta.crl"

	# BaRRy cannot auto-fill CRLDP in a TA because a TA has no parent.
	# Generate the valid baseline, then copy the complete, valid and
	# non-critical CRLDP Extension from ca1.cer into ta.cer.
	unset BARRY_GENERATE_KEYS
	run_barry
	mkdir -p "$CRLDP_WORK"

	perl - "$CRLDP_SOURCE_CA" "$CRLDP_TA_RSYNC" \
		"$CRLDP_WORK/mutated-ta.cer" "$CRLDP_WORK/tbs.der" <<'PERL'
use strict;
use warnings;

my ($source_path, $target_path, $output, $tbs_output) = @ARGV;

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

sub content_of {
	my ($data) = @_;
	my $tlv = parse_tlv($data, 0);
	die "Trailing DER data\n" if $tlv->{total} != length($data);
	return substr($data, $tlv->{content}, $tlv->{length});
}

sub tag_of {
	return parse_tlv($_[0], 0)->{tag};
}

sub split_tlvs {
	my ($data) = @_;
	my (@items, $offset);
	$offset = 0;
	while ($offset < length($data)) {
		my $tlv = parse_tlv($data, $offset);
		push @items, substr($data, $offset, $tlv->{total});
		$offset += $tlv->{total};
	}
	die "DER child boundary mismatch\n" if $offset != length($data);
	return @items;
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
	my ($tag, $body) = @_;
	return chr($tag) . encode_length(length($body)) . $body;
}

sub certificate_fields {
	my ($certificate) = @_;
	die "Certificate is not a SEQUENCE\n" if tag_of($certificate) != 0x30;
	my @fields = split_tlvs(content_of($certificate));
	die "Unexpected Certificate field count\n" if @fields != 3;
	return @fields;
}

sub extensions_from_tbs {
	my ($tbs) = @_;
	my @tbs_fields = split_tlvs(content_of($tbs));
	my $extensions_index = -1;
	for my $i (0 .. $#tbs_fields) {
		next if tag_of($tbs_fields[$i]) != 0xa3;
		die "Multiple extension containers\n" if $extensions_index >= 0;
		$extensions_index = $i;
	}
	die "Extension container not found\n" if $extensions_index < 0;
	my @wrapped = split_tlvs(content_of($tbs_fields[$extensions_index]));
	die "Malformed Extensions wrapper\n"
		if @wrapped != 1 || tag_of($wrapped[0]) != 0x30;
	my @extensions = split_tlvs(content_of($wrapped[0]));
	return (\@tbs_fields, $extensions_index, \@extensions);
}

my $source = read_all($source_path);
my @source_certificate_fields = certificate_fields($source);
my (undef, undef, $source_extensions) =
	extensions_from_tbs($source_certificate_fields[0]);

my $crldp_oid = pack('H*', '0603551d1f');
my $crldp_extension;
for my $extension (@$source_extensions) {
	next if tag_of($extension) != 0x30;
	my @fields = split_tlvs(content_of($extension));
	next if !@fields || $fields[0] ne $crldp_oid;
	die "Multiple source CRLDP extensions\n" if defined $crldp_extension;
	$crldp_extension = $extension;
}
die "Source CRLDP extension not found\n" if !defined $crldp_extension;

my $target = read_all($target_path);
my @target_certificate_fields = certificate_fields($target);
my ($target_tbs_fields, $extensions_index, $target_extensions) =
	extensions_from_tbs($target_certificate_fields[0]);
for my $extension (@$target_extensions) {
	next if tag_of($extension) != 0x30;
	my @fields = split_tlvs(content_of($extension));
	die "TA already contains CRLDP\n"
		if @fields && $fields[0] eq $crldp_oid;
}

push @$target_extensions, $crldp_extension;
my $new_extensions = make_tlv(0x30, join('', @$target_extensions));
$target_tbs_fields->[$extensions_index] = make_tlv(0xa3, $new_extensions);
my $new_tbs = make_tlv(0x30, join('', @$target_tbs_fields));
my $new_certificate = make_tlv(0x30,
	$new_tbs . $target_certificate_fields[1] . $target_certificate_fields[2]);

open my $out, '>:raw', $output or die "Cannot open $output: $!\n";
print {$out} $new_certificate;
close $out;
open my $tbs, '>:raw', $tbs_output
	or die "Cannot open $tbs_output: $!\n";
print {$tbs} $new_tbs;
close $tbs;
PERL
	test "$?" -eq 0 || fail "Cannot add CRLDP to self-signed TA"

	CRLDP_KEY_HASH=$(openssl x509 -inform DER -in "$CRLDP_TA_RSYNC" \
		-pubkey -noout | openssl pkey -pubin -outform DER \
		2> /dev/null | sha256sum | cut -d' ' -f1)
	CRLDP_TA_KEY=""
	for CRLDP_KEY_FILE in "${BARRY_KEYS_PATH:-custom/keys}"/*.pem; do
		CRLDP_CANDIDATE_HASH=$(openssl pkey -in "$CRLDP_KEY_FILE" \
			-pubout -outform DER 2> /dev/null \
			| sha256sum | cut -d' ' -f1)
		if test "$CRLDP_CANDIDATE_HASH" = "$CRLDP_KEY_HASH"; then
			CRLDP_TA_KEY="$CRLDP_KEY_FILE"
			break
		fi
	done
	test -n "$CRLDP_TA_KEY" || fail "Cannot find the TA private key"

	openssl dgst -sha256 -sign "$CRLDP_TA_KEY" \
		-out "$CRLDP_WORK/signature.bin" "$CRLDP_WORK/tbs.der" \
		|| fail "Cannot re-sign mutated TA"

	perl - "$CRLDP_WORK/mutated-ta.cer" "$CRLDP_WORK/signature.bin" \
		"$CRLDP_WORK/resigned-ta.cer" <<'PERL'
use strict;
use warnings;

my ($certificate_path, $signature_path, $output) = @ARGV;

sub read_all {
	my ($path) = @_;
	open my $fh, '<:raw', $path or die "Cannot open $path: $!\n";
	local $/;
	my $data = <$fh>;
	close $fh;
	return $data;
}

sub tlv {
	my ($data, $offset) = @_;
	my $first = ord(substr($data, $offset + 1, 1));
	my ($header, $length);
	if ($first < 128) {
		($header, $length) = (2, $first);
	} else {
		my $count = $first & 0x7f;
		die "Unsupported DER length\n" if $count < 1 || $count > 4;
		$header = 2 + $count;
		$length = 0;
		for my $i (0 .. $count - 1) {
			$length = ($length << 8)
			    | ord(substr($data, $offset + 2 + $i, 1));
		}
	}
	return ($header, $length, $header + $length);
}

my $certificate = read_all($certificate_path);
my $signature = read_all($signature_path);
my ($outer_header, undef, undef) = tlv($certificate, 0);
my $offset = $outer_header;
for (1 .. 2) {
	my (undef, undef, $total) = tlv($certificate, $offset);
	$offset += $total;
}
die "Certificate signature is not a BIT STRING\n"
	if ord(substr($certificate, $offset, 1)) != 0x03;
my ($header, $length, undef) = tlv($certificate, $offset);
die "Unexpected unused-bits value\n"
	if ord(substr($certificate, $offset + $header, 1)) != 0;
die "New signature has wrong length\n" if length($signature) != $length - 1;
substr($certificate, $offset + $header + 1, $length - 1, $signature);

open my $out, '>:raw', $output or die "Cannot open $output: $!\n";
print {$out} $certificate;
close $out;
PERL
	test "$?" -eq 0 || fail "Cannot insert the TA's new signature"

	mv "$CRLDP_WORK/resigned-ta.cer" "$CRLDP_TA_RSYNC"
	cp "$CRLDP_TA_RSYNC" "$CRLDP_TA_HTTP"

	openssl x509 -inform DER -in "$CRLDP_TA_RSYNC" -noout \
		-ext crlDistributionPoints > "$CRLDP_WORK/crldp.txt" 2>&1 \
		|| fail "Mutated TA is not valid DER"
	grep -Fq "$CRLDP_URI" "$CRLDP_WORK/crldp.txt" \
		|| fail "Mutated TA does not contain the intended CRLDP URI"
	openssl x509 -inform DER -in "$CRLDP_TA_RSYNC" -pubkey -noout \
		> "$CRLDP_WORK/ta-public.pem"
	openssl dgst -sha256 -verify "$CRLDP_WORK/ta-public.pem" \
		-signature "$CRLDP_WORK/signature.bin" "$CRLDP_WORK/tbs.der" \
		> "$CRLDP_WORK/verify.log" 2>&1 \
		|| fail "The re-signed TA does not verify"
}

crldp_add_to_self_signed_ta
run_rp

# Rejection of the trust anchor invalidates the whole repository.
check_vrps

check_http_requests \
	"/$TEST/ta.cer 200"

check_rsync_requests
