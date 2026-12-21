#!/bin/sh

# ca1.cer has a 3072-bit RSA modulus and public exponent 65537.
# RFC 7935 section 3 requires a 2048-bit modulus and exponent 65537.
# Its subordinate branch must be rejected.
. tools/checks.sh
. rp/$RP.sh

# RD cannot select RSA key-generation parameters. Supply matching private keys
# so BaRRy can keep all child signatures and SKI/AKI relationships valid.
# This RD has ten key-bearing objects: TA, two CAs, four ROAs, three manifests.
KEY_COUNT=10
KEY_DIR="$SANDBOX/keys"
mkdir -p "$KEY_DIR" || fail "Cannot create test key directory"

# keys.c sorts PEM filenames and allocates SHA-1(name) slots with linear probing.
# ta.cer and ca1.cer are the first two key-bearing nodes in this RD.
CA1_KEY_SLOT=$(python3 - "$KEY_COUNT" <<'PYCODE'
import hashlib
import sys

count = int(sys.argv[1])
def preferred_slot(name):
    return int.from_bytes(hashlib.sha1(name.encode()).digest()[:4], "big") % count

ta_slot = preferred_slot("ta.cer")
ca1_slot = preferred_slot("ca1.cer")
if ca1_slot == ta_slot:
    ca1_slot = (ca1_slot + 1) % count
print(ca1_slot)
PYCODE
) || fail "Cannot determine ca1 key slot"

:> "$SANDBOX/keygen.log"
for KEY_SLOT in $(seq 0 $((KEY_COUNT - 1))); do
	KEY_BITS=2048
	KEY_EXPONENT=65537
	if [ "$KEY_SLOT" -eq "$CA1_KEY_SLOT" ]; then
		KEY_BITS=3072
		KEY_EXPONENT=65537
	fi
	KEY_FILE=$(printf '%s/%02d.pem' "$KEY_DIR" "$KEY_SLOT")
	openssl genpkey -algorithm RSA \
		-pkeyopt "rsa_keygen_bits:$KEY_BITS" \
		-pkeyopt "rsa_keygen_pubexp:$KEY_EXPONENT" \
		-out "$KEY_FILE" >> "$SANDBOX/keygen.log" 2>&1 \
		|| fail "Key generation failed; see $SANDBOX/keygen.log"
done

BARRY_KEYS_PATH="$KEY_DIR"
BARRY_GENERATE_KEYS=0
run_barry
unset BARRY_KEYS_PATH BARRY_GENERATE_KEYS

run_rp

check_vrps \
	"10.2.1.0/24-24 => AS64503" \
	"10.2.2.0/24-24 => AS64504"

check_http_requests \
	"/$TEST/ta.cer 200" \
	"/$TEST/notification.xml 200" \
	"/$TEST/snapshot.xml 200"

check_rsync_requests
