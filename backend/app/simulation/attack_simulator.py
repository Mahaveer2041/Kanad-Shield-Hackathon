"""
Generates synthetic attack PCAP files using Scapy for demo purposes.
Run with: python -m app.simulation.attack_simulator
Requires root / CAP_NET_RAW for live injection; for PCAP generation it's not needed.
"""
import random
import time
import os
from datetime import datetime
from scapy.all import (
    IP, TCP, UDP, ICMP, DNS, DNSQR, Raw, wrpcap, Ether, RandShort, Packet
)
from typing import List

OUTPUT_DIR = "./demo_pcaps"


def _rand_external_ip() -> str:
    return f"{random.randint(1,223)}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}"


def _rand_internal_ip() -> str:
    return f"192.168.{random.randint(1,5)}.{random.randint(2,254)}"


# ── Attack generators ────────────────────────────────────────────────────────

def gen_port_scan(attacker: str = None, target: str = None) -> List[Packet]:
    attacker = attacker or _rand_external_ip()
    target = target or _rand_internal_ip()
    packets = []
    for port in random.sample(range(1, 65535), 80):
        pkt = (
            IP(src=attacker, dst=target) /
            TCP(sport=RandShort(), dport=port, flags="S")
        )
        packets.append(pkt)
    return packets


def gen_brute_force_ssh(attacker: str = None, target: str = None) -> List[Packet]:
    attacker = attacker or _rand_external_ip()
    target = target or _rand_internal_ip()
    packets = []
    for _ in range(50):
        # SYN
        packets.append(IP(src=attacker, dst=target) / TCP(sport=RandShort(), dport=22, flags="S"))
        # RST (simulating failed auth)
        packets.append(IP(src=attacker, dst=target) / TCP(sport=RandShort(), dport=22, flags="R"))
    return packets


def gen_dns_tunneling(victim: str = None) -> List[Packet]:
    victim = victim or _rand_internal_ip()
    c2_server = "8.8.4.4"
    # High-entropy subdomain queries (simulating iodine/dnscat)
    packets = []
    charset = "abcdef0123456789"
    for _ in range(40):
        encoded = "".join(random.choices(charset, k=random.randint(30, 55)))
        domain = f"{encoded}.covert-c2.attackerinfra.com"
        pkt = (
            IP(src=victim, dst=c2_server) /
            UDP(sport=RandShort(), dport=53) /
            DNS(rd=1, qd=DNSQR(qname=domain))
        )
        packets.append(pkt)
    return packets


def gen_data_exfiltration(victim: str = None, c2: str = None) -> List[Packet]:
    victim = victim or _rand_internal_ip()
    c2 = c2 or _rand_external_ip()
    packets = []
    sport = random.randint(49152, 65535)
    # Large FTP data transfer simulation
    for i in range(100):
        payload = bytes([random.randint(0, 255) for _ in range(1400)])
        pkt = IP(src=victim, dst=c2) / TCP(sport=sport, dport=21, flags="PA") / Raw(load=payload)
        packets.append(pkt)
    return packets


def gen_beaconing(victim: str = None, c2: str = None) -> List[Packet]:
    victim = victim or _rand_internal_ip()
    c2 = c2 or _rand_external_ip()
    packets = []
    port = 443
    sport = random.randint(49152, 65535)
    # Regular heartbeat connections (low jitter = beaconing)
    for _ in range(15):
        packets.append(IP(src=victim, dst=c2) / TCP(sport=sport, dport=port, flags="S"))
        packets.append(IP(src=c2, dst=victim) / TCP(sport=port, dport=sport, flags="SA"))
        packets.append(IP(src=victim, dst=c2) / TCP(sport=sport, dport=port, flags="A"))
        packets.append(IP(src=victim, dst=c2) / TCP(sport=sport, dport=port, flags="PA") / Raw(load=b"\x00" * 64))
        packets.append(IP(src=victim, dst=c2) / TCP(sport=sport, dport=port, flags="FA"))
    return packets


def gen_icmp_covert(attacker: str = None, target: str = None) -> List[Packet]:
    attacker = attacker or _rand_internal_ip()
    target = target or _rand_external_ip()
    packets = []
    for _ in range(20):
        # Oversized ICMP payload with "hidden" data
        payload = bytes([random.randint(32, 126) for _ in range(random.randint(200, 800))])
        pkt = IP(src=attacker, dst=target) / ICMP(type=8, code=0) / Raw(load=payload)
        packets.append(pkt)
    return packets


def gen_ddos(target: str = None) -> List[Packet]:
    target = target or _rand_internal_ip()
    packets = []
    for _ in range(300):
        src = _rand_external_ip()
        pkt = IP(src=src, dst=target) / TCP(sport=RandShort(), dport=80, flags="S")
        packets.append(pkt)
    return packets


def gen_lateral_movement(beachhead: str = None) -> List[Packet]:
    beachhead = beachhead or _rand_internal_ip()
    targets = [_rand_internal_ip() for _ in range(5)]
    packets = []
    for target in targets:
        for port in [445, 22, 3389]:
            packets.append(IP(src=beachhead, dst=target) / TCP(sport=RandShort(), dport=port, flags="S"))
            packets.append(IP(src=beachhead, dst=target) / TCP(sport=RandShort(), dport=port, flags="PA") /
                           Raw(load=b"SMB connect attempt" if port == 445 else b"SSH connect" if port == 22 else b"RDP connect"))
    return packets


# ── Normal background traffic ────────────────────────────────────────────────

def gen_normal_traffic(n: int = 200) -> List[Packet]:
    packets = []
    internal_ips = [_rand_internal_ip() for _ in range(10)]
    for _ in range(n):
        src = random.choice(internal_ips)
        dst = random.choice(["8.8.8.8", "1.1.1.1", "142.250.64.14", "20.112.52.29"])
        port = random.choice([80, 443, 53])
        if port == 53:
            domain = f"www.{random.choice(['google', 'microsoft', 'amazon', 'cloudflare'])}.com"
            pkt = IP(src=src, dst=dst) / UDP(sport=RandShort(), dport=53) / DNS(rd=1, qd=DNSQR(qname=domain))
        else:
            pkt = IP(src=src, dst=dst) / TCP(sport=RandShort(), dport=port, flags="S")
        packets.append(pkt)
    return packets


# ── Full demo PCAP builder ────────────────────────────────────────────────────

def build_demo_pcap(output_path: str = None) -> str:
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    output_path = output_path or os.path.join(OUTPUT_DIR, f"demo_attack_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap")

    all_packets = []
    all_packets += gen_normal_traffic(150)
    all_packets += gen_port_scan()
    all_packets += gen_brute_force_ssh()
    all_packets += gen_dns_tunneling()
    all_packets += gen_data_exfiltration()
    all_packets += gen_beaconing()
    all_packets += gen_icmp_covert()
    all_packets += gen_ddos()
    all_packets += gen_lateral_movement()
    all_packets += gen_normal_traffic(100)

    # Shuffle to mix attack and normal traffic
    random.shuffle(all_packets)

    wrpcap(output_path, all_packets)
    print(f"Demo PCAP written: {output_path} ({len(all_packets)} packets)")
    return output_path


if __name__ == "__main__":
    build_demo_pcap()
