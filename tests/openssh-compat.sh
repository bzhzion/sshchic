#!/bin/bash
# End-to-end check of SSHChic keys against a real OpenSSH ssh-keygen.
#
# Usage: tests/openssh-compat.sh <sshchic binary> <ssh-keygen binary>
#
# The ssh-keygen must be OpenSSH 10.6 or later (first release with ssh-mldsa44-ed25519).
# For every key type and search mode, it checks that OpenSSH:
#   1. derives from the private key the exact public key SSHChic wrote (ssh-keygen -y);
#   2. computes the fingerprint SSHChic printed (ssh-keygen -l);
#   3. signs with the private key, and the signature verifies against the public key;
#   4. can add a passphrase to the key and read it back.
# Then it proves the check can fail: a key whose Ed25519 seed is altered must not produce a
# signature that verifies against the original public key.
set -euo pipefail

SSHCHIC=$(realpath "$1")
KEYGEN=$(realpath "$2")
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

if ! "$KEYGEN" -t mldsa44-ed25519 -N "" -q -f probe </dev/null >/dev/null 2>&1; then
  echo "error: $KEYGEN cannot generate mldsa44-ed25519 keys (OpenSSH 10.6 or later required)"
  exit 2
fi
rm -f probe probe.pub
echo "signed content" > msg
FAILED=0

check() {
  local label=$1
  shift
  if "$@"; then
    echo "  ok   $label"
  else
    echo "  FAIL $label"
    FAILED=1
  fi
}

same() {
  [ -n "$1" ] && [ "$1" = "$2" ]
}

verify_signature() {
  local key=$1 pub=$2
  rm -f msg.sig
  "$KEYGEN" -Y sign -f "$key" -n sshchic-test msg >/dev/null 2>&1 || return 1
  echo "tester $(cut -d' ' -f1,2 "$pub")" > allowed
  "$KEYGEN" -Y verify -f allowed -I tester -n sshchic-test -s msg.sig < msg >/dev/null 2>&1
}

run_case() {
  local name=$1
  shift
  echo "== $name: sshchic $*"
  local out
  out=$("$SSHCHIC" "$@" -o "$name" -C "compat-$name" -j 2 2>/dev/null)
  local printed_fp
  printed_fp=$(echo "$out" | grep '^SHA256:' | head -1)
  local ours
  ours=$(cut -d' ' -f1,2 "$name.pub")

  check "private key file mode is 600" same "$(stat -c %a "$name")" 600
  check "ssh-keygen -y gives the same public key" same "$ours" "$("$KEYGEN" -y -f "$name" | cut -d' ' -f1,2)"
  check "fingerprint matches the printed one" same "$printed_fp" "$("$KEYGEN" -l -f "$name.pub" | cut -d' ' -f2)"
  check "signature verifies" verify_signature "$name" "$name.pub"
  cp "$name" "$name.enc"
  chmod 600 "$name.enc"
  "$KEYGEN" -p -f "$name.enc" -N passphrase-test -q >/dev/null 2>&1
  check "passphrase can be added" same "$ours" "$("$KEYGEN" -y -P passphrase-test -f "$name.enc" 2>/dev/null | cut -d' ' -f1,2)"
}

run_case ed-suffix -r 'A$'
run_case ed-fingerprint -f -r '^a'
run_case pq-suffix --pq -r 'A$'
run_case pq-fingerprint --pq -f -r '^a'
run_case pq-full --pq -r 'A'

echo "== the check can fail: altered Ed25519 seed in a hybrid key"
python3 - pq-suffix tampered <<'EOF'
import base64, sys
lines = open(sys.argv[1]).read().splitlines()
raw = bytearray(base64.b64decode("".join(lines[1:-1])))
# The Ed25519 seed is the last 32 bytes before the comment string (4-byte length + text).
comment = b"compat-pq-suffix"
raw[raw.rfind(comment) - 4 - 1] ^= 1
b = base64.b64encode(bytes(raw)).decode()
with open(sys.argv[2], "w") as f:
    f.write(lines[0] + "\n" + "\n".join(b[i:i + 70] for i in range(0, len(b), 70)) + "\n" + lines[-1] + "\n")
EOF
chmod 600 tampered
if verify_signature tampered pq-suffix.pub; then
  echo "  FAIL a tampered key still signs for the original public key"
  FAILED=1
else
  echo "  ok   a tampered key no longer signs for the original public key"
fi

echo "== keys written with a passphrase by sshchic"
for kind in ed pq; do
  flag=()
  [ "$kind" = pq ] && flag=(--pq)
  SSHCHIC_TEST_PASS='phrase de test' "$SSHCHIC" "${flag[@]}" -r 'A$' --passphrase-env SSHCHIC_TEST_PASS \
    -o "$kind-pass" -C "compat-$kind-pass" -j 2 >/dev/null 2>&1
  ours=$(cut -d' ' -f1,2 "$kind-pass.pub")
  check "$kind: private key file mode is 600" same "$(stat -c %a "$kind-pass")" 600
  check "$kind: ssh-keygen opens it with the passphrase" \
    same "$ours" "$("$KEYGEN" -y -P 'phrase de test' -f "$kind-pass" 2>/dev/null | cut -d' ' -f1,2)"
  check "$kind: ssh-keygen refuses a wrong passphrase" \
    bash -c '! "$1" -y -P "phrase de tesT" -f "$2" >/dev/null 2>&1' _ "$KEYGEN" "$kind-pass"
  check "$kind: ssh-keygen refuses no passphrase" \
    bash -c '! "$1" -y -P "" -f "$2" >/dev/null 2>&1' _ "$KEYGEN" "$kind-pass"
  # Removing the passphrase rewrites the file from what ssh-keygen decrypted: the clear key
  # must then sign for the public key sshchic wrote.
  cp "$kind-pass" "$kind-clear"
  chmod 600 "$kind-clear"
  "$KEYGEN" -p -P 'phrase de test' -N '' -f "$kind-clear" -q >/dev/null 2>&1 || true
  check "$kind: decrypted key signs for the public key" verify_signature "$kind-clear" "$kind-pass.pub"
done

echo "== refusal to overwrite"
if "$SSHCHIC" -r 'A$' -o ed-suffix >/dev/null 2>&1; then
  echo "  FAIL an existing key was overwritten without --force"
  FAILED=1
else
  echo "  ok   an existing key is not overwritten without --force"
fi

exit $FAILED
