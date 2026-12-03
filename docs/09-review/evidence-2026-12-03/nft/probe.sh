#!/bin/sh
# nftables semantics probe for finding CR-06.
# Run inside a private network namespace so the host is not touched:
#   sudo unshare -n sh probe.sh
# Needs root, nft and python3. TCP port 2222 on the loopback stands in for a public
# management port; there is no real overlay interface in the namespace, so steps 5-7
# name the loopback as the "overlay" interface to exercise the accept path.
set -u
cd "$(dirname "$0")"

# bring the loopback up (the namespace starts with it down; no iproute2 needed)
python3 -I -c "
import socket,fcntl,struct
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
flags=struct.unpack('16sH',fcntl.ioctl(s,0x8913,struct.pack('16sH',b'lo',0)))[1]
fcntl.ioctl(s,0x8914,struct.pack('16sH',b'lo',flags|1))
"
# listener
python3 -I -c "
import socket,threading,time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('127.0.0.1',2222)); s.listen(8)
def serve():
    while True:
        c,_=s.accept(); c.close()
threading.Thread(target=serve,daemon=True).start()
time.sleep(60)
" &
sleep 1
try() { python3 -I -c "
import socket
s=socket.socket(); s.settimeout(2)
try:
    s.connect(('127.0.0.1',2222)); print('$1: CONNECTED')
except Exception as e:
    print('$1: BLOCKED (%s)' % type(e).__name__)
"; }
load() { nft -f "$1" || { echo "nft load failed: $1"; kill %1 2>/dev/null; exit 1; }; }

try "1 no firewall"

load existing-plus-guard.nft
try "2 existing table allows the port; mrsn_guard (earlier priority) drops non-overlay input"
nft delete table inet mrsn_guard
try "3 rollback = delete table inet mrsn_guard"
echo "  existing_fw allow rule still present, count = $(nft list table inet existing_fw | grep -c 'tcp dport 2222 accept')"

nft flush ruleset
load accept-only.nft
try "4 mrsn_guard accepts the port; another table has policy drop and no allow rule"

nft flush ruleset
sed 's/iifname "wt0"/iifname "lo"/' existing-plus-guard.nft > /tmp/mrsn-probe-5.nft
load /tmp/mrsn-probe-5.nft
try "5 same as 2, with the loopback named as the overlay interface"

nft flush ruleset
nft -c -f proposed.nft && echo "  syntax check proposed.nft: OK"
nft -c -f forward-syntax-check.nft && echo "  syntax check forward-syntax-check.nft: OK"
sed -e 's/iifname "wt0"/iifname "lo"/g' -e 's/{ 22, 3389 }/{ 2222 }/' -e 's|100.96.0.0/16|127.0.0.0/8|' proposed.nft > /tmp/mrsn-probe-6.nft
load /tmp/mrsn-probe-6.nft
try "6 proposed table; source inside the overlay set, arriving on the overlay interface"

nft flush ruleset
sed -e 's/iifname "wt0"/iifname "lo"/g' -e 's/{ 22, 3389 }/{ 2222 }/' proposed.nft > /tmp/mrsn-probe-7.nft
load /tmp/mrsn-probe-7.nft
try "7 proposed table; source outside the overlay set"
nft delete table inet mrsn_guard
try "8 after deleting the proposed table"

rm -f /tmp/mrsn-probe-5.nft /tmp/mrsn-probe-6.nft /tmp/mrsn-probe-7.nft
kill %1 2>/dev/null
