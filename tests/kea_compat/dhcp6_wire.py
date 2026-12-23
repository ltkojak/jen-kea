"""
tests/kea_compat/dhcp6_wire.py
───────────────────────────────
(Q283) A DHCPv6 client on a wire nobody else is on. Standard library only, run as root INSIDE the network namespace of the kea-dhcp6 under test, as a plain script
(never imported by the product, and it imports nothing of Jen's):

    python3 tests/kea_compat/dhcp6_wire.py up                       # make the link: a veth pair, both ends in THIS namespace
    python3 tests/kea_compat/dhcp6_wire.py exchange <duid hex> <n>  # SOLICIT, then REQUEST, as that client; prints one JSON object
    python3 tests/kea_compat/dhcp6_wire.py down                     # take the link away

The link is a veth pair whose two ends are both in the namespace the script runs in: `jen283s` (kea-dhcp6 listens on it) and `jen283c` (the client's end). Nothing bridges
either end to anything, so a frame sent on one end can only arrive at the other: no DHCPv6 packet of this script or of the daemon can reach a network. This is the method the
measurements of `pass/q283/m6/FACTS.md` used on the test machine (`systemd-nspawn --private-network`); the compatibility job enters the namespace of a container started with
`--network none`, and the system stack enters the namespace of its Kea host (`nsenter -t <pid> -n`).

The client is a raw `AF_PACKET` sender of hand-built IPv6/UDP frames to `ff02::1:2`, port 547: what a host on the link sends. Its hardware address is made up
(`02:83:5a:00:00:<n>`) and its source is that address's EUI-64 link-local, which no kernel owns: an address of the namespace itself would be answered over `lo` and never cross
the pair, so the server's end is given a permanent neighbor entry for it instead (the measurements' method).
It asks for one address (IA_NA) and one prefix (IA_PD) and carries a vendor class (enterprise 4491, `jen-probe6`), so a class test of the daemon has something to match and a
packet dump has something to show. `exchange` prints `{"duid", "solicit": <reply | null>, "request": <reply | null>}`; a reply is `{"msgtype", "tid", "addresses",
"prefixes", "status", "server_id"}`.
"""

import json
import select
import socket
import struct
import subprocess
import sys
import time

SERVER_IF = "jen283s"
CLIENT_IF = "jen283c"
SERVER_ADDRESS = "2001:db8:283::1"
ENTERPRISE = 4491
VENDOR_DATA = b"jen-probe6"
ALL_DHCP = "ff02::1:2"
ALL_DHCP_MAC = "33:33:00:01:00:02"


def sh(command):
    return subprocess.run(command, shell=True, capture_output=True, text=True)


def link_local(interface):
    for line in sh(f"ip -6 -o addr show dev {interface} scope link").stdout.splitlines():
        parts = line.split()
        if "inet6" in parts and "tentative" not in parts:
            return parts[parts.index("inet6") + 1].split("/")[0]
    return ""


def eui64_link_local(mac):
    raw = bytearray(_mac_bytes(mac))
    raw[0] ^= 2
    return _n6(b"\xfe\x80" + bytes(6) + bytes(raw[:3]) + b"\xff\xfe" + bytes(raw[3:]))


def up():
    """The veth pair, up, IPv6 on, no duplicate address detection and no router advertisements, the server's address on the server's end. Idempotent."""
    notes = {}
    sh("ip link set lo up")
    for knob in ("all.disable_ipv6=0", "default.disable_ipv6=0", "default.accept_dad=0", "default.accept_ra=0"):
        notes[knob] = sh(f"sysctl -w net.ipv6.conf.{knob}").returncode
    if sh(f"ip link show {SERVER_IF}").returncode != 0:
        made = sh(f"ip link add {SERVER_IF} type veth peer name {CLIENT_IF}")
        if made.returncode != 0:
            raise SystemExit("the veth pair could not be made: " + made.stderr.strip())
    for interface in (SERVER_IF, CLIENT_IF):
        for knob in ("disable_ipv6=0", "accept_dad=0", "accept_ra=0"):
            sh(f"sysctl -w net.ipv6.conf.{interface}.{knob}")
        sh(f"ip link set {interface} up")
    sh(f"ip -6 addr replace {SERVER_ADDRESS}/64 dev {SERVER_IF} nodad")
    for _ in range(80):
        if link_local(SERVER_IF) and link_local(CLIENT_IF):
            break
        time.sleep(0.25)
    notes["server_link_local"] = link_local(SERVER_IF)
    notes["client_link_local"] = link_local(CLIENT_IF)
    notes["links"] = sorted(
        line.split()[0].split("@")[0] for line in sh("ip -br link").stdout.splitlines() if line.strip()
    )
    if not (notes["server_link_local"] and notes["client_link_local"]):
        raise SystemExit("no link-local address on the veth pair: " + json.dumps(notes))
    return notes


def down():
    sh(f"ip link del {SERVER_IF}")
    return {
        "links": sorted(line.split()[0].split("@")[0] for line in sh("ip -br link").stdout.splitlines() if line.strip())
    }


# ── frames ────────────────────────────────────────────────────────────────────────────────────────────────────────────


def _mac_bytes(text):
    return bytes.fromhex(text.replace(":", ""))


def _p6(address):
    return socket.inet_pton(socket.AF_INET6, address)


def _n6(raw):
    return socket.inet_ntop(socket.AF_INET6, raw)


def _checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def frame6(src_mac, dst_mac, src, dst, sport, dport, payload):
    s, d = _p6(src), _p6(dst)
    length = 8 + len(payload)
    udp = struct.pack("!HHHH", sport, dport, length, 0) + payload
    check = _checksum(s + d + struct.pack("!I3xB", length, 17) + udp) or 0xFFFF
    udp = struct.pack("!HHHH", sport, dport, length, check) + payload
    return (
        _mac_bytes(dst_mac)
        + _mac_bytes(src_mac)
        + b"\x86\xdd"
        + struct.pack("!IHBB", 0x60000000, length, 17, 64)
        + s
        + d
        + udp
    )


def opt(code, data=b""):
    return struct.pack("!HH", code, len(data)) + data


def _options(raw):
    out, i = [], 0
    while i + 4 <= len(raw):
        code, length = struct.unpack("!HH", raw[i : i + 4])
        out.append((code, raw[i + 4 : i + 4 + length]))
        i += 4 + length
    return out


def decode(payload):
    """What a reply says, as far as the tests read it."""
    reply = {
        "msgtype": payload[0],
        "tid": hex(int.from_bytes(payload[1:4], "big")),
        "addresses": [],
        "prefixes": [],
        "status": [],
        "server_id": "",
    }
    for code, value in _options(payload[4:]):
        if code == 2:
            reply["server_id"] = value.hex()
        elif code == 13:
            reply["status"].append(struct.unpack("!H", value[:2])[0])
        elif code in (3, 25):
            for sub, body in _options(value[12:]):
                if sub == 5:
                    reply["addresses"].append(_n6(body[:16]))
                elif sub == 26:
                    reply["prefixes"].append(f"{_n6(body[9:25])}/{body[8]}")
                elif sub == 13:
                    reply["status"].append(struct.unpack("!H", body[:2])[0])
    return reply


class Wire:
    """Sends a frame out of the client's end and reads what kea-dhcp6 sends back to it."""

    def __init__(self, number):
        if not link_local(SERVER_IF):
            raise SystemExit(f"no link-local address on {SERVER_IF}: run `up` first")
        self.rx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        self.rx.bind((CLIENT_IF, 0))
        self.tx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
        self.tx.bind((CLIENT_IF, 0))
        self.mac = f"02:83:5a:00:00:{number:02x}"
        self.address = eui64_link_local(self.mac)
        sh(f"ip -6 neigh replace {self.address} lladdr {self.mac} dev {SERVER_IF} nud permanent")

    def close(self):
        self.rx.close()
        self.tx.close()

    def ask(self, payload, tid, wait=3.0):
        frame = frame6(self.mac, ALL_DHCP_MAC, self.address, ALL_DHCP, 546, 547, payload)
        for _attempt in range(2):
            while select.select([self.rx], [], [], 0)[0]:
                self.rx.recv(1 << 16)
            self.tx.send(frame)
            end = time.time() + wait
            while time.time() < end:
                if not select.select([self.rx], [], [], 0.1)[0]:
                    continue
                packet, address = self.rx.recvfrom(1 << 16)
                if address[2] == 4 or packet[12:14] != b"\x86\xdd" or packet[20] != 17:
                    continue  # our own frame going out, or not IPv6/UDP
                sport, _dport = struct.unpack("!HH", packet[54:58])
                data = packet[62:]
                if sport == 547 and len(data) >= 4 and int.from_bytes(data[1:4], "big") == tid:
                    return decode(data)
        return None


def exchange(duid_hex, number):
    """SOLICIT, then REQUEST naming the server that answered, as the client `duid_hex`. `number` (1..255) makes the two transaction ids: 0x283n01 and 0x283n02."""
    duid = bytes.fromhex(duid_hex.replace(":", ""))
    number = int(number) & 0xFF
    wire = Wire(number)
    try:
        vendor = opt(16, struct.pack("!I", ENTERPRISE) + struct.pack("!H", len(VENDOR_DATA)) + VENDOR_DATA)
        ias = opt(3, struct.pack("!III", number, 0, 0)) + opt(25, struct.pack("!III", 0x1000 + number, 0, 0))
        base = opt(1, duid) + opt(8, b"\0\0") + opt(6, struct.pack("!H", 23)) + vendor + ias
        tid = 0x283000 + (number << 8) + 1
        solicit = wire.ask(bytes([1]) + tid.to_bytes(3, "big") + base, tid)
        request = None
        if solicit and solicit["server_id"]:
            tid += 1
            body = base + opt(2, bytes.fromhex(solicit["server_id"]))
            request = wire.ask(bytes([3]) + tid.to_bytes(3, "big") + body, tid)
        return {
            "duid": duid.hex(),
            "solicit": solicit,
            "request": request,
            "client_address": wire.address,
            "mac": wire.mac,
        }
    finally:
        wire.close()


if __name__ == "__main__":
    action = sys.argv[1] if len(sys.argv) > 1 else ""
    if action == "up":
        print(json.dumps(up()))
    elif action == "down":
        print(json.dumps(down()))
    elif action == "exchange" and len(sys.argv) == 4:
        print(json.dumps(exchange(sys.argv[2], sys.argv[3])))
    else:
        raise SystemExit("usage: dhcp6_wire.py up | down | exchange <duid hex> <number>")
