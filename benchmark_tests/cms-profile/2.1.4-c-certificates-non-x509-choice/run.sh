#!/bin/sh

# Replace the sole X.509 CertificateChoice in roa1-1.roa with a correctly
# signed PKCS #6 extendedCertificate [0] (RFC 5652, Sections 10.2.2 and 12.1).
# RFC 6488, Section 2.1.4 requires the ordinary RPKI EE certificate choice.
. tools/checks.sh
. rp/$RP.sh
. "$SRCDIR/../../cms-signature/common.sh"

prepare_valid_roa

# BaRRy exposes only the ordinary EE certificate in RD. Wrap that same
# certificate after generation, keeping eContent and SignerInfos unchanged.
# extendedCertificate permits SignedData.version = 3; other [3] and v2AttrCert
# would require versions 5 and 4, introducing another RPKI profile violation.
CA_CERT="sandbox/rsyncd/content/$TEST/ta/ca1.cer"
openssl x509 -inform DER -in "$CA_CERT" -pubkey -noout \
	> "$CMS_WORK/ca-public.pem" \
	|| fail "Cannot extract the issuing CA public key"
CA_KEY_HASH=$(openssl pkey -pubin -in "$CMS_WORK/ca-public.pem" -outform DER \
	2> /dev/null | sha256sum | cut -d' ' -f1)
CA_KEY=""
for KEY_FILE in "${BARRY_KEYS_PATH:-custom/keys}"/*.pem; do
	KEY_HASH=$(openssl pkey -in "$KEY_FILE" -pubout -outform DER \
		2> /dev/null | sha256sum | cut -d' ' -f1)
	if test "$KEY_HASH" = "$CA_KEY_HASH"; then
		CA_KEY="$KEY_FILE"
		break
	fi
done
test -n "$CA_KEY" || fail "Cannot find the issuing CA private key"

perl - "$ROA" "$CMS_WORK" "$CA_KEY" <<'PERL'
use strict;
use warnings;

my ($path, $work, $ca_key) = @ARGV;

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
	my $ci = parse_one($cms, 0);
	die "ContentInfo is not one complete SEQUENCE\n"
		if $ci->{tag} != 0x30 || $ci->{end} != length($cms);
	my @ci_fields = parse_all($ci->{value});
	die "Unexpected ContentInfo layout\n"
		if @ci_fields != 2 || $ci_fields[0]->{tag} != 0x06
		|| $ci_fields[1]->{tag} != 0xa0;
	my $sd = parse_one($ci_fields[1]->{value}, 0);
	die "SignedData is not one complete SEQUENCE\n"
		if $sd->{tag} != 0x30 || $sd->{end} != length($ci_fields[1]->{value});
	return ($ci_fields[0]->{full}, parse_all($sd->{value}));
}

my ($content_type, @fields) = decode_signed_data(read_all($path));
die "Unexpected baseline SignedData layout\n"
	if @fields != 5 || $fields[0]->{full} ne tlv(0x02, "\x03")
	|| $fields[1]->{tag} != 0x31 || $fields[2]->{tag} != 0x30
	|| $fields[3]->{tag} != 0xa0 || $fields[4]->{tag} != 0x31;
my @certificates = parse_all($fields[3]->{value});
die "Expected exactly one original X.509 certificate\n"
	if @certificates != 1 || $certificates[0]->{tag} != 0x30;
my $certificate = $certificates[0]->{full};
my @certificate_fields = parse_all($certificates[0]->{value});
my $sha256_rsa = tlv(0x30,
	tlv(0x06, pack('H*', '2a864886f70d01010b')) . tlv(0x05, ''));
die "Expected a SHA-256/RSA baseline certificate\n"
	if @certificate_fields != 3 || $certificate_fields[1]->{full} ne $sha256_rsa;

# ExtendedCertificateInfo contains version 0, the unchanged EE certificate,
# and a nonempty SET OF Attribute. Use PKCS #9 unstructuredName (IA5String).
my $attribute = tlv(0x30,
	tlv(0x06, pack('H*', '2a864886f70d010902'))
	. tlv(0x31, tlv(0x16, 'Synthetic extended certificate')));
my $info = tlv(0x30, tlv(0x02, "\x00") . $certificate . tlv(0x31, $attribute));
write_all("$work/extended-certificate-info.der", $info);
system('openssl', 'dgst', '-sha256', '-sign', $ca_key,
	'-out', "$work/extended-certificate-signature.bin",
	"$work/extended-certificate-info.der") == 0
	or die "Cannot sign ExtendedCertificateInfo\n";
my $signature = read_all("$work/extended-certificate-signature.bin");
my $extended_value = $info . $sha256_rsa . tlv(0x03, "\x00" . $signature);

# Both tags are [0] IMPLICIT: the outer CertificateSet contains exactly one
# extendedCertificate choice, whose SEQUENCE tag is replaced by [0].
my @mutated_fields = map { $_->{full} } @fields;
$mutated_fields[3] = tlv(0xa0, tlv(0xa0, $extended_value));
my $mutated = tlv(0x30, $content_type
	. tlv(0xa0, tlv(0x30, join('', @mutated_fields))));

my ($check_type, @check_fields) = decode_signed_data($mutated);
die "Unexpected mutated SignedData layout\n"
	if $check_type ne $content_type || @check_fields != @fields;
for my $index (0, 1, 2, 4) {
	die "Unexpected change outside certificates at field $index\n"
		if $check_fields[$index]->{full} ne $fields[$index]->{full};
}
my @choices = parse_all($check_fields[3]->{value});
die "Expected exactly one extendedCertificate [0] choice\n"
	if @choices != 1 || $choices[0]->{tag} != 0xa0;
my @extended_fields = parse_all($choices[0]->{value});
die "Unexpected ExtendedCertificate encoding\n"
	if @extended_fields != 3 || $extended_fields[0]->{full} ne $info
	|| $extended_fields[1]->{full} ne $sha256_rsa
	|| $extended_fields[2]->{full} ne tlv(0x03, "\x00" . $signature);
my @info_fields = parse_all($extended_fields[0]->{value});
die "The wrapped EE certificate changed\n"
	if @info_fields != 3 || $info_fields[1]->{full} ne $certificate;

write_all($path, $mutated);
PERL
test "$?" -eq 0 || fail "Cannot construct the non-X.509 CertificateChoice"

openssl dgst -sha256 -verify "$CMS_WORK/ca-public.pem" \
	-signature "$CMS_WORK/extended-certificate-signature.bin" \
	"$CMS_WORK/extended-certificate-info.der" \
	> "$CMS_WORK/extended-certificate-verify.log" 2>&1 \
	|| fail "The extended certificate signature does not verify"
openssl asn1parse -inform DER -in "$ROA" \
	> "$CMS_WORK/certificates-non-x509-asn1.txt" 2>&1 \
	|| fail "The non-X.509 CertificateChoice ROA is not valid DER"

# Supply the original signer certificate externally for this construction
# check: the mutated CertificateSet intentionally has no ordinary X.509 choice.
openssl cms -verify -binary -inform DER -in "$ROA" -noverify -nointern \
	-certfile "$CMS_WORK/ee.pem" \
	-out "$CMS_WORK/mutated-content.der" \
	> "$CMS_WORK/mutated-verify.log" 2>&1 \
	|| fail "The original ROA CMS signature no longer verifies"
cmp -s "$CMS_WORK/original-content.der" "$CMS_WORK/mutated-content.der" \
	|| fail "Replacing the CertificateChoice unexpectedly changed ROA eContent"

publish_mutated_roa
run_rp
check_only_target_roa_rejected
