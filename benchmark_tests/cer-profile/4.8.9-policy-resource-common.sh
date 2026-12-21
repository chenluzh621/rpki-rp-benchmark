# Shared helpers for Certificate Policy and resource-extension OID mismatch
# tests. BaRRy exposes resource extnID fields directly, but does not expose
# the Certificate Policies extnValue.

policy_resource_verify_ca_oids() {
	PRV_CA="$1"
	PRV_POLICY="$2"
	PRV_IP="$3"
	PRV_AS="$4"
	PRV_WORK="$SANDBOX/policy-resource-check"

	mkdir -p "$PRV_WORK"
	openssl x509 -inform DER -in "$PRV_CA" -noout -text \
		> "$PRV_WORK/certificate.txt" 2>&1 \
		|| fail "Cannot decode ca1.cer"

	PRV_COUNT=$(grep -Ec \
		"Policy: ${PRV_POLICY}[[:space:]]*$" \
		"$PRV_WORK/certificate.txt")
	test "$PRV_COUNT" -eq 1 \
		|| fail "ca1.cer does not contain exactly one $PRV_POLICY policy"

	PRV_COUNT=$(grep -Ec \
		'^[[:space:]]+X509v3 Certificate Policies: critical[[:space:]]*$' \
		"$PRV_WORK/certificate.txt")
	test "$PRV_COUNT" -eq 1 \
		|| fail "ca1.cer's Certificate Policies extension must be critical"

	PRV_COUNT=$(grep -Ec \
		"^[[:space:]]+${PRV_IP}: critical[[:space:]]*$" \
		"$PRV_WORK/certificate.txt")
	test "$PRV_COUNT" -eq 1 \
		|| fail "ca1.cer does not contain exactly one critical $PRV_IP extension"

	PRV_COUNT=$(grep -Ec \
		"^[[:space:]]+${PRV_AS}: critical[[:space:]]*$" \
		"$PRV_WORK/certificate.txt")
	test "$PRV_COUNT" -eq 1 \
		|| fail "ca1.cer does not contain exactly one critical $PRV_AS extension"

	PRV_COUNT=$(grep -Ec \
		'Policy: ipAddr-asNumber(v2)?[[:space:]]*$' \
		"$PRV_WORK/certificate.txt")
	test "$PRV_COUNT" -eq 1 \
		|| fail "ca1.cer must contain exactly one RPKI Certificate Policy"

	PRV_COUNT=$(grep -Ec \
		'^[[:space:]]+sbgp-ipAddrBlock(v2)?: critical[[:space:]]*$' \
		"$PRV_WORK/certificate.txt")
	test "$PRV_COUNT" -eq 1 \
		|| fail "ca1.cer must contain exactly one critical IP resources extension"

	PRV_COUNT=$(grep -Ec \
		'^[[:space:]]+sbgp-autonomousSysNum(v2)?: critical[[:space:]]*$' \
		"$PRV_WORK/certificate.txt")
	test "$PRV_COUNT" -eq 1 \
		|| fail "ca1.cer must contain exactly one critical AS resources extension"
}

policy_resource_mutate_policy_v2() {
	PRM_CA="sandbox/rsyncd/content/$TEST/ta/ca1.cer"
	PRM_TA="sandbox/rsyncd/content/$TEST/ta.cer"
	PRM_MANIFEST="sandbox/rsyncd/content/$TEST/ta/ta.mft"
	PRM_SNAPSHOT="sandbox/apache2/content/$TEST/snapshot.xml"
	PRM_NOTIFICATION="sandbox/apache2/content/$TEST/notification.xml"
	PRM_WORK="$SANDBOX/certificate-update"

	mkdir -p "$PRM_WORK"
	PRM_ORIGINAL_HASH=$(sha256sum "$PRM_CA" | cut -d' ' -f1)

	perl - "$PRM_CA" "$PRM_WORK/mutated-ca.cer" \
	    "$PRM_WORK/tbs.der" <<'PERL'
use strict;
use warnings;

my ($input, $output, $tbs_output) = @ARGV;
open my $fh, '<:raw', $input or die "Cannot open $input: $!\n";
local $/;
my $cert = <$fh>;
close $fh;

sub tlv {
	my ($data, $offset) = @_;
	my $first = ord(substr($data, $offset + 1, 1));
	my ($header, $length);
	if ($first < 128) {
		$header = 2;
		$length = $first;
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

# id-cp-ipAddr-asNumber (1.3.6.1.5.5.7.14.2) to
# id-cp-ipAddr-asNumber-v2 (1.3.6.1.5.5.7.14.3).
my $old = pack('H*', '06082b06010505070e02');
my $new = pack('H*', '06082b06010505070e03');
my $count = ($cert =~ s/\Q$old\E/$new/g);
die "Expected one v1 policy OID, found $count\n" if $count != 1;

my ($outer_header, undef, undef) = tlv($cert, 0);
my $tbs_offset = $outer_header;
die "TBSCertificate is not a SEQUENCE\n"
	if ord(substr($cert, $tbs_offset, 1)) != 0x30;
my (undef, undef, $tbs_total) = tlv($cert, $tbs_offset);

open my $out, '>:raw', $output or die "Cannot open $output: $!\n";
print {$out} $cert;
close $out;
open my $tbs, '>:raw', $tbs_output
	or die "Cannot open $tbs_output: $!\n";
print {$tbs} substr($cert, $tbs_offset, $tbs_total);
close $tbs;
PERL
	test "$?" -eq 0 || fail "Cannot replace ca1.cer's policy OID"

	eku_resign_certificate "$PRM_WORK/mutated-ca.cer" \
		"$PRM_WORK/tbs.der" "$PRM_TA" "$PRM_WORK/signature.bin" \
		"$PRM_WORK/resigned-ca.cer" "$PRM_WORK/ta-public.pem"
	mv "$PRM_WORK/resigned-ca.cer" "$PRM_CA"

	PRM_MUTATED_HASH=$(sha256sum "$PRM_CA" | cut -d' ' -f1)
	test "$PRM_MUTATED_HASH" != "$PRM_ORIGINAL_HASH" \
		|| fail "ca1.cer did not change"

	rehash_and_resign_manifest "$PRM_MANIFEST" \
		"$PRM_ORIGINAL_HASH" "$PRM_MUTATED_HASH"
	replace_snapshot_object "$PRM_SNAPSHOT" \
		"rsync://localhost:8873/rpki/$TEST/ta/ca1.cer" "$PRM_CA"
	replace_snapshot_object "$PRM_SNAPSHOT" \
		"rsync://localhost:8873/rpki/$TEST/ta/ta.mft" "$PRM_MANIFEST"
	realign_snapshot_hash "$PRM_SNAPSHOT" "$PRM_NOTIFICATION"
}
