// The lease file (--lease-file): what the provider gave each uplink, kept
// from one run of the router to the next, so that a router that starts again
// asks for the same address and the same prefix, and knows which prefix the
// LAN hosts had when the provider gives another one.
//
// The main lcore reads it once, before the workers run, and writes it again
// each time worker 0 says a lease changed (Shared::leases): a worker never
// touches a file. It is a text file, one line per lease:
//
//   written 1765620000
//   dhcp wan mac 02:11:22:33:44:55 address 100.64.3.7/22 gateway 100.64.0.1 server 100.64.0.1 lease 3600 until 1765623600 dns 100.64.0.53,100.64.0.54
//   dhcp6 wan duid 00030001021122334455 prefix 2001:db8:aa00::/56 server 000300010200005100ff preferred-until 1765620020 valid-until 1765620040
//
// Times are seconds since 1970 ("never" for a lease without an end): the
// router's own clock (clock_ms) starts anew with every run. A lease is the
// provider's answer to one client, so each line names the uplink and what
// the provider knows the client by, the MAC address of the port or the
// DHCPv6 client identifier; a line for another one is not used.
#pragma once
#include <string>
#include <vector>

#include "dhcp.hpp"
#include "dhcpd.hpp"

namespace nr {

// The text of the file. `mac` is Shared::mac, by port; now_ms and wall_s are
// the same moment on the router's clock and in seconds since 1970.
std::string leases_text(const Config& c, const rte_ether_addr* mac, const Leases& l, uint64_t now_ms, int64_t wall_s);

// The leases of a file's text that this configuration can still use, their
// times on the router's clock. What is left out, and why, is added to
// `notes`, one line each.
Leases leases_parse(const std::string& text, const Config& c, const rte_ether_addr* mac, uint64_t now_ms, int64_t wall_s,
                    std::vector<std::string>& notes);

// The whole file, or its first `most` bytes; false when it cannot be read (`missing`: there is none).
bool leases_read(const std::string& path, std::string& text, bool& missing, size_t most = 65536);
// Replaces the file in one step: a reader sees the old text or the new one.
bool leases_write(const std::string& path, const std::string& text, std::string& err);

// The other file (--lan-dhcp-leases): the leases the router's own DHCP server
// gave the hosts of the LAN networks (dhcpd.hpp), kept so that a router that
// starts again knows which address is whose. Read and written like the first
// one, with leases_read and leases_write. One line per lease:
//
//   written 1765620000
//   host lan address 192.168.10.137 mac aa:bb:cc:dd:ee:ff id 01aabbccddeeff until 1765663200 name laptop
//
// `id` is what the server knows the host by, in hexadecimal; `name`, which
// may be missing, the host name it gave. A lease that has run out stays in
// the file: its host gets the address again while nobody else needed it.
std::string dhcpd_text(const Config& c, const DhcpdRows& rows, uint64_t now_ms, int64_t wall_s);
// The leases of a file's text, their times on the router's clock, for the
// networks that have a server in this configuration. What is left out, and
// why, is added to `notes`.
DhcpdRows dhcpd_parse(const std::string& text, const Config& c, uint64_t now_ms, int64_t wall_s, std::vector<std::string>& notes);
// How large a file of such leases is read at most.
constexpr size_t DHCPD_FILE_MAX = 16u << 20;

}  // namespace nr
