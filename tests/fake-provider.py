#!/usr/bin/env python3
"""The provider's side of tests/e2e-dhcp.sh, on one VLAN of an interface:

  - a DHCP server,
  - a DHCPv6 server that delegates a prefix,
  - a router that advertises itself (the IPv6 gateway).

Like a provider that knows its own access box, it answers DHCP and DHCPv6
only to a client that has the MAC address of the box, sends the options the
box sends, and marks its messages with 802.1p priority 6. Everything else it
writes down and ignores.

Usage: fake-provider.py IFACE VLAN BOX_MAC STATE_DIR

IFACE is the interface that carries the VLAN (not the VLAN interface): the
priority of a frame is read from its tag. The kernel's own VLAN interface on
top of it does ARP, neighbour discovery and the traffic.

STATE_DIR holds what the test changes while this runs:
  addr4     the IPv4 address leased (a renewal of another one is refused)
  prefix6   the prefix delegated, "ADDR/LEN" (a renewal of another one takes
            it back and gives this one)
  lease4    how long the address is leased for, in seconds (without the
            file: 20, so that the renewal comes after 10)
  life6     "T1 T2 PREFERRED VALID" of the delegation, in seconds (without
            the file: 10 16 20 40)
and what it reads:
  log       one JSON object per line for every message of the box
"""
import json, os, select, socket, struct, sys, time

IFACE, VLAN, BOX_MAC, STATE = sys.argv[1], int(sys.argv[2]), sys.argv[3].lower(), sys.argv[4]
BOX = bytes.fromhex(BOX_MAC.replace(":", ""))
SERVER4 = socket.inet_aton("100.64.0.1")
MASK4 = socket.inet_aton("255.255.252.0")
LL = socket.inet_pton(socket.AF_INET6, "fe80::1")
SERVER_DUID = bytes.fromhex("000300010200005100ff")
BOX_CLASS = b"FSVDSL_livebox.Internet.softathome.Livebox7"
AUTH = bytes.fromhex(os.environ.get("AUTH_HEX", ""))
VENDOR6 = bytes.fromhex("0000040e0005") + b"sagem"

log = open(os.path.join(STATE, "log"), "a", buffering=1)


def say(**kw):
    kw["t"] = round(time.time(), 2)
    log.write(json.dumps(kw) + "\n")


def state(name):
    with open(os.path.join(STATE, name)) as f:
        return f.read().strip()


def numbers(name, default):
    """The numbers of a state file, or the default while there is no such file."""
    try:
        v = [int(x) for x in state(name).split()]
    except (OSError, ValueError):
        return default
    return v if len(v) == len(default) else default


def csum(data):
    if len(data) & 1:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff


sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
sock.bind((IFACE, 0))
sock.setsockopt(263, 8, 1)        # SOL_PACKET, PACKET_AUXDATA: the tag of a frame comes beside it
ifindex = socket.if_nametoindex(IFACE)
sock.setsockopt(263, 1, struct.pack("iHH8s", ifindex, 1, 0, b""))   # PACKET_ADD_MEMBERSHIP, promiscuous
with open("/sys/class/net/%s/address" % IFACE) as f:
    MY_MAC = bytes.fromhex(f.read().strip().replace(":", ""))
# Nobody listens on these ports in the kernel: without a socket it would answer "port unreachable".
hold4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
hold4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
hold4.bind(("0.0.0.0", 67))
hold6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
hold6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
hold6.bind(("::", 547))


def send(dmac, ethertype, payload):
    sock.send(dmac + MY_MAC + struct.pack("!HH", 0x8100, VLAN) + struct.pack("!H", ethertype) + payload)


# ---- DHCP ---------------------------------------------------------------------

def dhcp4_reply(req, kind, yiaddr, to_everyone):
    b = bytearray(240)
    b[0], b[1], b[2] = 2, 1, 6
    b[4:8] = req[4:8]             # the exchange
    b[16:20] = yiaddr
    b[28:34] = req[28:34]
    b[236:240] = bytes.fromhex("63825363")
    opts = bytes([53, 1, kind, 54, 4]) + SERVER4
    if kind != 6:
        opts += bytes([51, 4]) + struct.pack("!I", numbers("lease4", [20])[0]) + bytes([1, 4]) + MASK4 + bytes([3, 4]) + SERVER4
        opts += bytes([6, 4]) + SERVER4
    b += opts + b"\xff"
    dst = b"\xff\xff\xff\xff" if to_everyone else yiaddr
    udp = struct.pack("!HHHH", 67, 68, 8 + len(b), 0) + bytes(b)
    pseudo = SERVER4 + dst + struct.pack("!BBH", 0, 17, len(udp))
    udp = udp[:6] + struct.pack("!H", csum(pseudo + udp) or 0xffff) + udp[8:]
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0) + SERVER4 + dst
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    send(b"\xff" * 6 if to_everyone else req[28:34], 0x0800, ip + udp)


def dhcp4(frame, prio, ip):
    ihl = (ip[0] & 15) * 4
    b = ip[ihl + 8:]
    if len(b) < 240 or b[0] != 1 or b[236:240] != bytes.fromhex("63825363"):
        return
    opts, o = {}, 240
    while o < len(b) and b[o] != 255:
        if b[o] == 0:
            o += 1
            continue
        opts[b[o]] = bytes(b[o + 2:o + 2 + b[o + 1]])
        o += 2 + b[o + 1]
    kind = opts.get(53, b"\0")[0]
    why = None
    if frame[6:12] != BOX or b[28:34] != BOX:
        why = "not the MAC address of the box"
    elif prio != 6:
        why = "priority %d, not 6" % prio
    elif opts.get(60) != b"sagem":
        why = "option 60"
    elif opts.get(61) != b"\x01" + BOX:
        why = "option 61"
    elif opts.get(77) != bytes([len(BOX_CLASS)]) + BOX_CLASS:
        why = "option 77"
    elif opts.get(90) != AUTH:
        why = "option 90"
    ciaddr = socket.inet_ntoa(b[12:16])
    everyone = frame[0:6] == b"\xff" * 6
    say(proto="dhcp4", type=kind, prio=prio, to="everyone" if everyone else "server", ciaddr=ciaddr, tos=ip[1],
        opts={str(k): v.hex() for k, v in opts.items()}, refused=why)
    if why:
        return
    lease = socket.inet_aton(state("addr4"))
    if kind == 1:
        dhcp4_reply(b, 2, lease, True)
    elif kind == 3:
        asked = opts.get(50, b[12:16])
        if asked != lease:
            dhcp4_reply(b, 6, b"\0\0\0\0", True)
        else:
            dhcp4_reply(b, 5, lease, False)       # to the address itself, at the MAC address of the box


# ---- DHCPv6 -------------------------------------------------------------------

def opt6(code, value):
    return struct.pack("!HH", code, len(value)) + value


def udp6(src, dst, sport, dport, payload):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    pseudo = src + dst + struct.pack("!IHBB", len(udp), 0, 0, 17)
    udp = udp[:6] + struct.pack("!H", csum(pseudo + udp) or 0xffff) + udp[8:]
    return struct.pack("!IHBB", 0x60000000, len(udp), 17, 64) + src + dst + udp


def dhcp6(frame, prio, ip):
    b = ip[48:]
    if len(b) < 4:
        return
    kind, xid = b[0], b[1:4]
    opts, o = {}, 4
    while o + 4 <= len(b):
        code, ln = struct.unpack("!HH", b[o:o + 4])
        opts[code] = bytes(b[o + 4:o + 4 + ln])
        o += 4 + ln
    why = None
    if frame[6:12] != BOX:
        why = "not the MAC address of the box"
    elif prio != 6:
        why = "priority %d, not 6" % prio
    elif opts.get(1) != bytes.fromhex("00030001") + BOX:
        why = "option 1"
    elif opts.get(11) != AUTH:
        why = "option 11"
    elif opts.get(15) != struct.pack("!H", len(BOX_CLASS)) + BOX_CLASS:
        why = "option 15"
    elif opts.get(16) != VENDOR6:
        why = "option 16"
    elif 25 not in opts:
        why = "no IA_PD"
    ia = opts.get(25, b"")
    named = None
    if len(ia) >= 12 + 4 + 25 and struct.unpack("!H", ia[12:14])[0] == 26:
        named = "%s/%d" % (socket.inet_ntop(socket.AF_INET6, ia[25:41]), ia[24])
    say(proto="dhcp6", type=kind, prio=prio, tclass=(ip[0] << 4 | ip[1] >> 4) & 0xff, hlim=ip[7], prefix=named,
        server=opts.get(2, b"").hex(), opts={str(k): v.hex() for k, v in opts.items()}, refused=why)
    if why or kind not in (1, 3, 5, 6):
        return
    if kind in (3, 5) and opts.get(2) != SERVER_DUID:
        return
    addr, plen = state("prefix6").split("/")
    prefix = socket.inet_pton(socket.AF_INET6, addr)
    inside = b""
    if kind != 1 and named and named != "%s/%s" % (socket.inet_ntop(socket.AF_INET6, prefix), plen):
        inside += opt6(26, struct.pack("!IIB", 0, 0, ia[24]) + ia[25:41])     # taken back
    t1, t2, preferred, valid = numbers("life6", [10, 16, 20, 40])
    inside += opt6(26, struct.pack("!IIB", preferred, valid, int(plen)) + prefix)
    body = bytes([2 if kind == 1 else 7]) + xid + opt6(1, opts[1]) + opt6(2, SERVER_DUID)
    body += opt6(25, ia[0:4] + struct.pack("!II", t1, t2) + inside)
    send(frame[6:12], 0x86dd, udp6(LL, ip[8:24], 547, 546, body))


# ---- the router of the link -----------------------------------------------------

def advertise():
    dst = socket.inet_pton(socket.AF_INET6, "ff02::1")
    icmp = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 30, 0, 0) + bytes([1, 1]) + MY_MAC
    pseudo = LL + dst + struct.pack("!IHBB", len(icmp), 0, 0, 58)
    icmp = icmp[:2] + struct.pack("!H", csum(pseudo + icmp)) + icmp[4:]
    send(bytes.fromhex("333300000001"), 0x86dd, struct.pack("!IHBB", 0x60000000, len(icmp), 58, 255) + LL + dst + icmp)


say(proto="start")
next_ra = 0
while True:
    now = time.time()
    if now >= next_ra:
        advertise()
        next_ra = now + 3
    if not select.select([sock], [], [], 0.2)[0]:
        continue
    try:
        data, anc, _, addr = sock.recvmsg(4096, 256)
    except OSError:               # the interface is gone: the router was stopped
        break
    if addr[2] == 4:              # a frame this side sent
        continue
    tci = None
    for level, kind, cd in anc:
        if level == 263 and kind == 8:
            status, _, _, _, _, t, _ = struct.unpack("IIIHHHH", cd[:20])
            if status & 0x10:
                tci = t
    if tci is None or tci & 0xfff != VLAN or len(data) < 34:
        continue
    prio = tci >> 13
    ethertype = struct.unpack("!H", data[12:14])[0]
    ip = data[14:]
    from_box = data[6:12] == BOX
    if ethertype == 0x0806 and from_box:
        say(proto="arp", prio=prio, op=ip[7])
    elif ethertype == 0x0800:
        ihl = (ip[0] & 15) * 4
        if ip[9] == 17 and len(ip) >= ihl + 8 and struct.unpack("!H", ip[ihl + 2:ihl + 4])[0] == 67:
            dhcp4(data, prio, ip)
        elif from_box:
            say(proto="traffic4", prio=prio, src=socket.inet_ntoa(ip[12:16]), ipproto=ip[9])
    elif ethertype == 0x86dd and len(ip) >= 48:
        if ip[6] == 17 and struct.unpack("!H", ip[42:44])[0] == 547:
            dhcp6(data, prio, ip)
        elif ip[6] == 58 and ip[40] in (133, 135, 136) and from_box:
            say(proto="nd", prio=prio, type=ip[40])
            if ip[40] == 133:
                advertise()
        elif from_box:
            say(proto="traffic6", prio=prio, src=socket.inet_ntop(socket.AF_INET6, ip[8:24]), nh=ip[6])
