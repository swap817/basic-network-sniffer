#!/usr/bin/env python3
"""
Network Packet Sniffer
=======================
A learning-focused tool for capturing live network traffic and inspecting
how data flows through the OSI layers (Ethernet -> IP -> TCP/UDP/ICMP -> payload).

Requires: scapy   (pip install scapy --break-system-packages)
Must be run with elevated privileges (sudo on Linux/Mac, Admin on Windows),
since raw packet capture needs access to the network interface.

Usage:
    sudo python3 packet_sniffer.py                 # sniff all traffic, 0 = infinite
    sudo python3 packet_sniffer.py -c 50            # stop after 50 packets
    sudo python3 packet_sniffer.py -i eth0           # choose a specific interface
    sudo python3 packet_sniffer.py -f "tcp port 80"  # BPF filter, e.g. only HTTP
    sudo python3 packet_sniffer.py --save capture.pcap  # also write to a pcap file
"""

import argparse
import datetime
import sys

try:
    from scapy.all import sniff, wrpcap, get_if_list
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.l2 import Ether
    from scapy.layers.dns import DNS, DNSQR
    from scapy.packet import Raw
except ImportError:
    print("Scapy is not installed. Install it with:")
    print("    pip install scapy --break-system-packages")
    sys.exit(1)


# ----------------------------------------------------------------------
# Packet counters — a quick running summary of what's been seen so far
# ----------------------------------------------------------------------
stats = {
    "total": 0,
    "tcp": 0,
    "udp": 0,
    "icmp": 0,
    "other": 0,
}


def describe_packet(pkt):
    """
    Break a captured packet down layer by layer and print a human-readable
    summary. This is the core "protocol analysis" step: for every packet,
    we look at Ethernet (Layer 2), IP (Layer 3), and TCP/UDP/ICMP (Layer 4),
    then show whatever payload the application layer carried.
    """
    stats["total"] += 1
    timestamp = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]

    lines = [f"\n[{timestamp}] Packet #{stats['total']}"]

    # ---------- Layer 2: Ethernet ----------
    if pkt.haslayer(Ether):
        eth = pkt[Ether]
        lines.append(f"  Ethernet | src MAC: {eth.src}  dst MAC: {eth.dst}  type: 0x{eth.type:04x}")

    # ---------- Layer 3: IP ----------
    if pkt.haslayer(IP):
        ip = pkt[IP]
        lines.append(
            f"  IP       | {ip.src} -> {ip.dst}  "
            f"ttl={ip.ttl}  proto={ip.proto}  len={ip.len}"
        )

        # ---------- Layer 4: TCP ----------
        if pkt.haslayer(TCP):
            stats["tcp"] += 1
            tcp = pkt[TCP]
            flags = tcp.sprintf("%TCP.flags%")
            lines.append(
                f"  TCP      | {ip.src}:{tcp.sport} -> {ip.dst}:{tcp.dport}  "
                f"flags={flags}  seq={tcp.seq}  ack={tcp.ack}"
            )
            lines.append(f"  Protocol guess: {guess_app_protocol(tcp.sport, tcp.dport)}")

        # ---------- Layer 4: UDP ----------
        elif pkt.haslayer(UDP):
            stats["udp"] += 1
            udp = pkt[UDP]
            lines.append(
                f"  UDP      | {ip.src}:{udp.sport} -> {ip.dst}:{udp.dport}  len={udp.len}"
            )
            lines.append(f"  Protocol guess: {guess_app_protocol(udp.sport, udp.dport)}")

            # DNS is a great example protocol to decode further since it's
            # human-readable and shows how application data rides on UDP.
            if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
                query_name = pkt[DNSQR].qname.decode(errors="ignore")
                qr = "response" if pkt[DNS].qr == 1 else "query"
                lines.append(f"  DNS      | {qr} for '{query_name}'")

        # ---------- Layer 4: ICMP ----------
        elif pkt.haslayer(ICMP):
            stats["icmp"] += 1
            icmp = pkt[ICMP]
            lines.append(f"  ICMP     | type={icmp.type} code={icmp.code}")

        else:
            stats["other"] += 1

    else:
        stats["other"] += 1
        lines.append("  Non-IP packet (e.g. ARP) — showing summary only:")
        lines.append(f"  {pkt.summary()}")

    # ---------- Payload ----------
    if pkt.haslayer(Raw):
        raw_bytes = bytes(pkt[Raw].load)
        lines.append(f"  Payload  | {len(raw_bytes)} bytes")
        lines.append(f"  {format_payload_preview(raw_bytes)}")

    print("\n".join(lines))


def guess_app_protocol(sport, dport):
    """
    Very simple well-known-port lookup to connect the transport layer
    (TCP/UDP port numbers) to the application protocol that likely uses it.
    Real protocol identification is more nuanced, but this is a solid
    starting point for learning.
    """
    well_known = {
        20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP",
        53: "DNS", 67: "DHCP-Server", 68: "DHCP-Client", 80: "HTTP",
        110: "POP3", 123: "NTP", 143: "IMAP", 443: "HTTPS", 3306: "MySQL",
        3389: "RDP", 5353: "mDNS", 8080: "HTTP-ALT",
    }
    for port in (sport, dport):
        if port in well_known:
            return well_known[port]
    return "unknown / not in well-known port list"


def format_payload_preview(raw_bytes, max_len=64):
    """
    Show a short preview of the raw payload in two forms:
    printable ASCII (dots for non-printable bytes) and hex.
    Truncated to keep output readable.
    """
    chunk = raw_bytes[:max_len]
    ascii_repr = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
    hex_repr = " ".join(f"{b:02x}" for b in chunk)
    suffix = "..." if len(raw_bytes) > max_len else ""
    return f"ASCII: {ascii_repr}{suffix}\n  HEX:   {hex_repr}{suffix}"


def print_summary():
    print("\n" + "=" * 50)
    print("CAPTURE SUMMARY")
    print("=" * 50)
    print(f"Total packets : {stats['total']}")
    print(f"  TCP         : {stats['tcp']}")
    print(f"  UDP         : {stats['udp']}")
    print(f"  ICMP        : {stats['icmp']}")
    print(f"  Other       : {stats['other']}")
    print("=" * 50)


def main():
    parser = argparse.ArgumentParser(description="Educational network packet sniffer using Scapy")
    parser.add_argument("-i", "--interface", help="Network interface to sniff on (default: all)")
    parser.add_argument("-c", "--count", type=int, default=0,
                         help="Number of packets to capture, 0 = infinite (default: 0)")
    parser.add_argument("-f", "--filter", default="",
                         help='BPF filter string, e.g. "tcp port 80" or "udp"')
    parser.add_argument("--save", help="Optional path to save captured packets as a .pcap file")
    parser.add_argument("--list-interfaces", action="store_true",
                         help="List available network interfaces and exit")
    args = parser.parse_args()

    if args.list_interfaces:
        print("Available interfaces:")
        for iface in get_if_list():
            print(f"  - {iface}")
        return

    print("Starting packet capture. Press Ctrl+C to stop.")
    print(f"Interface : {args.interface or 'all'}")
    print(f"Filter    : {args.filter or 'none'}")
    print(f"Count     : {'infinite' if args.count == 0 else args.count}")

    captured = []

    def handler(pkt):
        describe_packet(pkt)
        if args.save:
            captured.append(pkt)

    try:
        sniff(
            iface=args.interface if args.interface else None,
            filter=args.filter if args.filter else None,
            prn=handler,
            count=args.count,
            store=False,
        )
    except PermissionError:
        print("\nPermission denied. Try running with sudo (Linux/Mac) or as Administrator (Windows).")
        sys.exit(1)
    except KeyboardInterrupt:
        pass
    finally:
        print_summary()
        if args.save and captured:
            wrpcap(args.save, captured)
            print(f"Saved {len(captured)} packets to {args.save}")


if __name__ == "__main__":
    main()
