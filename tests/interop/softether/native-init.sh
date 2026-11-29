#!/bin/sh
# Provision the SoftEther VPN Server for the *native* SE-VPN interop cell.
#
# Distinct from sstp-init.sh next to it, and deliberately so: that script
# enables the SSTP clone server, which is a compatibility layer bolted onto the
# same daemon. This one touches none of that. The native protocol is what
# SoftEther's own client speaks to its own server, it is on by default on 443,
# and it is the one veepin's softether row claims.
#
# What it does need is an account to log in as -- the image invents a random
# user with a random password on first boot, which is fine for a product and
# useless for a test -- and SecureNAT, which supplies a virtual gateway at
# 192.168.30.1 that answers ARP and ICMP. That gateway is what the cell pings,
# and it is a real SoftEther data path answering, not a second veepin.
#
# It runs as a sidecar against the already-started server container and exits 0
# once provisioning succeeds, so the cell can gate on its completion.
set -eu

SERVER="${SERVER:-server}"
SPW="${SPW:-seadmin}"
USER="${SE_USER:-alice}"
PASS="${SE_PASS:-s3cret}"
HUB="${HUB:-DEFAULT}"

# vpncmd has no timeout of its own, and against a server that isn't ready it
# can block forever (see sstp-init.sh), so every call is bounded.
vc() { timeout 20 vpncmd "$SERVER" /SERVER /PASSWORD:"$SPW" "$@"; }

# Wait for the management port to answer.
i=1
while [ "$i" -le 40 ]; do
    if vc /CMD ServerInfoGet >/dev/null 2>&1; then
        break
    fi
    echo "native-init: waiting for VPN server ($i)..."
    i=$((i + 1))
    sleep 2
done

# UserCreate failing is not fatal (vpncmd returns 0 for a duplicate), so the
# account's existence ends the loop, not an exit status. Without that the
# cell's failure mode is an authentication error that reads like a digest bug,
# which is a long way to walk to discover the user was never made.
provisioned() {
    printf 'Hub %s\nUserGet %s\nexit\n' "$HUB" "$USER" | vc | grep -q "^User Name.*$USER"
}

# Interactive mode (piped) rather than the /HUB admin form, which hangs in this
# image -- the same finding sstp-init.sh records, and it is still true. Each
# step is idempotent, so a timed-out attempt is retried whole.
n=1
until provisioned; do
    if [ "$n" -gt 6 ]; then
        echo "native-init: user $USER was not created in $((n - 1)) attempts" >&2
        exit 1
    fi
    echo "native-init: provisioning (attempt $n)"
    printf 'Hub %s\nUserCreate %s /GROUP:none /REALNAME:none /NOTE:none\nUserPasswordSet %s /PASSWORD:%s\nSecureNatEnable\nexit\n' \
        "$HUB" "$USER" "$USER" "$PASS" | vc || true
    n=$((n + 1))
done

echo "native-init: provisioning complete (user=$USER, SecureNAT gateway 192.168.30.1)"
