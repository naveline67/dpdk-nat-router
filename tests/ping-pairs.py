#!/usr/bin/env python3
"""Pairs of pings: the second leaves GAP microseconds after the first, so its
answer reaches the router while the lcore that took the first one is still
polling. Then a pause of 50 ms, and the next pair. Needs root (a raw socket).

    sudo tests/ping-pairs.py TARGET PAIRS GAP_US [GAP_US...]
    sudo ip netns exec nr-lan tests/ping-pairs.py 192.168.1.19 200 250 300 350 400 450 500

Prints, for each gap, how long the answers to the first and to the second of
a pair took, and how many took more than 20 ms: an answer that the card
keeps until the next frame comes waits for the next pair.

Not a test: a probe for a port or a card whose first packets after a pause
are in doubt. Run it once with every lcore polling (--idle-sleep 0) before
reading anything into its numbers: port 0 of this machine's X710 delays or
loses about one second answer in a hundred by itself.
"""
import os, socket, struct, sys, time

target, pairs, gaps = sys.argv[1], int(sys.argv[2]), [int(g) for g in sys.argv[3:]]
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
s.settimeout(0.4)
ident = os.getpid() & 0xffff

def csum(data):
    if len(data) & 1:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xffff)
    total += total >> 16
    return ~total & 0xffff

def echo(seq):
    body = struct.pack("!BBHHH", 8, 0, 0, ident, seq) + b"x" * 32
    return body[:2] + struct.pack("!H", csum(body)) + body[4:]

seq, late_all = 0, 0
for gap in gaps:
    rtt = {0: [], 1: []}
    lost = 0
    for _ in range(pairs):
        sent = {}
        first, second = seq, seq + 1
        seq = (seq + 2) & 0xffff
        t0 = time.perf_counter_ns()
        s.sendto(echo(first), (target, 0)); sent[first] = (t0, 0)
        while time.perf_counter_ns() - t0 < gap * 1000:
            pass
        t1 = time.perf_counter_ns()
        s.sendto(echo(second), (target, 0)); sent[second] = (t1, 1)
        end = time.monotonic() + 0.4
        while sent and time.monotonic() < end:
            try:
                data = s.recv(2048)
            except socket.timeout:
                break
            now = time.perf_counter_ns()
            ihl = (data[0] & 15) * 4
            kind, _, _, rid, rseq = struct.unpack("!BBHHH", data[ihl:ihl + 8])
            if kind == 0 and rid == ident and rseq in sent:
                at, which = sent.pop(rseq)
                rtt[which].append((now - at) / 1e6)
        lost += len(sent)
        time.sleep(0.05)
    line = f"gap {gap:>4} us:"
    for which, name in ((0, "first"), (1, "second")):
        v = sorted(rtt[which])
        if v:
            late = sum(1 for x in v if x > 20)
            late_all += late if which else 0
            line += f"  {name} median {v[len(v) // 2]:.2f} max {v[-1]:.2f} ms, over 20 ms: {late} of {len(v)};"
    print(line + f" lost {lost}")
print(f"second answers over 20 ms: {late_all}")
