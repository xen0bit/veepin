#!/bin/sh
# Provision the SoftEther SSTP server for the interop test. The siomiz image
# auto-generates a random user and does not enable SSTP, so we drive vpncmd to a
# deterministic state: SSTP on, a known MS-CHAPv2 user, and SecureNAT (which
# supplies a DHCP pool and a pingable virtual gateway at 192.168.30.1).
#
# It runs as a sidecar against the already-started server container and exits 0
# once provisioning succeeds, so the test can gate on its completion.
set -eu

SERVER="${SERVER:-server}"
SPW="${SPW:-sstpadmin}"
USER="${SSTP_USER:-sstpuser}"
PASS="${SSTP_PASS:-sstppass}"
HUB="${HUB:-DEFAULT}"

# vpncmd has no timeout of its own, and against a server that isn't ready it
# can block forever. Compose then waits on this sidecar until the cell's
# compose-up timer kills everything: that was the sstp and softether shards'
# "compose up was killed after 8m0s". So every call is bounded, and
# provisioning is retried until the account is really there.
vc() { timeout 20 vpncmd "$SERVER" /SERVER /PASSWORD:"$SPW" "$@"; }

# Wait for the management port to answer.
i=1
while [ "$i" -le 40 ]; do
    if vc /CMD ServerInfoGet >/dev/null 2>&1; then
        break
    fi
    echo "sstp-init: waiting for VPN server ($i)..."
    i=$((i + 1))
    sleep 2
done

provisioned() {
    printf 'Hub %s\nUserGet %s\nexit\n' "$HUB" "$USER" | vc | grep -q "^User Name.*$USER"
}

# Enable SSTP, create the user, set its password, and turn on SecureNAT.
# Interactive mode (piped) is used because the /HUB admin form of vpncmd hangs
# in this image. Each step is idempotent, so a timed-out attempt is retried
# whole until the user exists.
n=1
until provisioned; do
    if [ "$n" -gt 6 ]; then
        echo "sstp-init: could not provision the server in $((n - 1)) attempts" >&2
        exit 1
    fi
    echo "sstp-init: provisioning (attempt $n)"
    vc /CMD SstpEnable yes || true
    printf 'Hub %s\nUserCreate %s /GROUP:none /REALNAME:none /NOTE:none\nUserPasswordSet %s /PASSWORD:%s\nSecureNatEnable\nexit\n' \
        "$HUB" "$USER" "$USER" "$PASS" | vc || true
    n=$((n + 1))
done

echo "sstp-init: provisioning complete (user=$USER, SecureNAT gateway 192.168.30.1)"
