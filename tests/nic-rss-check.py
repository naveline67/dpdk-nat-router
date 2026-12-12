#!/usr/bin/env python3
"""Read-only check of a NIC's RSS model, on a port run by the kernel driver.

Predicts the RX queue of UDP flows from the key and redirection table the
driver reports (standard Toeplitz over src ip, dst ip, src port, dst port;
queue = table[hash & (size - 1)]), then looks at the per-queue counters to see
where the packets really arrived. The steering in src/steer.hpp relies on
exactly this model. Changes nothing on the interface; sends DNS queries.

    sudo ethtool -x IFACE | tests/nic-rss-check.py IFACE LOCAL_IPV4
"""
import re, socket, struct, subprocess, sys, time
if len(sys.argv) != 3:
    sys.exit(__doc__)
IF, local = sys.argv[1], sys.argv[2]
x = sys.stdin.read()                      # output of `ethtool -x`
table = [int(v) for line in re.findall(r"^\s+\d+:((?:\s+\d+)+)$", x, re.M) for v in line.split()]
key = bytes(int(b, 16) for b in re.search(r"RSS hash key:\n([0-9a-f:]+)", x).group(1).split(":"))

def toeplitz(key, data):
    h, v = 0, int.from_bytes(key[:4], "big")
    for i, byte in enumerate(data):
        for b in range(7, -1, -1):
            if byte >> b & 1: h ^= v
            v = (v << 1) & 0xffffffff
            if i + 4 < len(key) and key[i + 4] >> b & 1: v |= 1
    return h

def counters():
    out = subprocess.run(["ethtool", "-S", IF], capture_output=True, text=True).stdout
    return {int(q): int(n) for q, n in re.findall(r"rx-(\d+)\.packets: (\d+)", out)}

query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
print(f"table size {len(table)}, key {len(key)} bytes")
good = total = 0
for resolver in ("8.8.8.8", "1.1.1.1", "9.9.9.9"):
    for lport in (41001, 41002, 47777, 52345, 33333, 60606):
        tup = socket.inet_aton(resolver) + socket.inet_aton(local) + struct.pack(">HH", 53, lport)
        h = toeplitz(key, tup)
        predicted = table[h & (len(table) - 1)]
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((local, lport)); s.settimeout(0.3)
        before = counters()
        got = 0
        for _ in range(120):
            s.sendto(query, (resolver, 53))
            try: s.recvfrom(2048); got += 1
            except socket.timeout: pass
        time.sleep(0.2)
        after = counters()
        s.close()
        delta = {q: after[q] - before[q] for q in after}
        actual = max(delta, key=delta.get)
        ok = got > 100 and delta[predicted] >= got; total += 1; good += ok
        print(f"{resolver}:53 -> :{lport}  hash {h:08x}  predicted queue {predicted:2d}  "
              f"got +{delta[predicted]} for {got} replies  {'OK' if ok else 'MISMATCH'}")
print(f"{good}/{total} flows landed on the predicted queue")
