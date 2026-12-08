"""Szybki parser musi dawać to samo co parse_packet() oparte na scapy."""
import random
from datetime import datetime

import pytest
from scapy.all import ARP, GRE, ICMP, IP, TCP, UDP, CookedLinux, Dot1Q, Ether, IPv6, Raw, wrpcap, wrpcapng

from netguard.data_processing.fast_pcap import read_parsed_packets
from netguard.data_processing.pcap_importer import parse_packet, read_pcap_file


def ip(**kwargs):
    return IP(src="10.0.0.1", dst="192.168.1.20", **kwargs)


def sample_packets():
    return [
        Ether() / ip() / TCP(sport=40000, dport=80),
        Ether() / ip() / TCP(sport=40000, dport=443, options=[("MSS", 1460)]) / Raw(b"x" * 100),
        Ether() / ip() / UDP(sport=53000, dport=53) / Raw(b"q" * 30),
        Ether() / ip() / ICMP(),
        Ether() / Dot1Q(vlan=7) / ip() / TCP(sport=1, dport=2),
        Ether() / ip(options=b"\x01\x01\x01\x01") / UDP(sport=3, dport=4),
        Ether() / ARP(),
        Ether() / IPv6() / TCP(),
        Ether() / ip(proto=47) / GRE(),
        Ether() / ip() / ip() / TCP(),
        Ether() / ip(frag=10, proto=6) / Raw(b"z" * 40),
        Ether() / ip(flags="MF") / UDP(sport=9, dport=10) / Raw(b"f" * 16),
        Ether() / ip() / TCP(sport=5, dport=6) / Raw(b"") / Raw(b"\x00" * 6),  # wypełnienie ramki
        Ether(bytes(Ether() / ip() / TCP(sport=7, dport=8) / Raw(b"y" * 200))[:80]),  # ucięty pakiet
        Ether(bytes(Ether() / ip() / TCP(sport=7, dport=8))[:30]),  # ucięty nagłówek IP
    ]


def reference(path):
    return [parse_packet(packet, "pcap", "t.pcap") for packet in read_pcap_file(path)]


def assert_same(actual, expected):
    assert len(actual) == len(expected)
    for index, (got, want) in enumerate(zip(actual, expected)):
        if want is None or got is None:
            assert got == want, f"pakiet {index}"
            continue
        times = [datetime.fromisoformat(d.pop("timestamp")) for d in (got, want)]
        assert abs((times[0] - times[1]).total_seconds()) < 1e-5, f"czas pakietu {index}"
        assert got == want, f"pakiet {index}"


def stamp(packets):
    rng = random.Random(1)
    for i, packet in enumerate(packets):
        packet.time = 1700000000 + i + rng.random()
    return packets


@pytest.mark.parametrize("writer", [wrpcap, wrpcapng])
def test_matches_scapy_parser(tmp_path, writer):
    path = str(tmp_path / "t.pcap")
    writer(path, stamp(sample_packets()))

    assert_same(list(read_parsed_packets(path, "t.pcap")), reference(path))


@pytest.mark.parametrize("packets", [
    [ip() / TCP(sport=1, dport=2), ip() / UDP(sport=3, dport=4)],  # surowe IP
    [CookedLinux(proto=0x0800) / ip() / TCP(sport=1, dport=2)],     # Linux „any”
])
def test_matches_scapy_parser_for_other_link_types(tmp_path, packets):
    path = str(tmp_path / "t.pcap")
    wrpcap(path, stamp(packets))

    assert_same(list(read_parsed_packets(path, "t.pcap")), reference(path))


def test_matches_scapy_parser_on_sample_capture():
    path = "data/monday_sample.pcap"
    expected = [parse_packet(packet, "pcap", "t.pcap") for packet in read_pcap_file(path)]

    assert_same(list(read_parsed_packets(path, "t.pcap")), expected)


def test_missing_and_invalid_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        list(read_parsed_packets(str(tmp_path / "brak.pcap"), "x"))
    broken = tmp_path / "zly.pcap"
    broken.write_bytes(b"to nie jest pcap")
    with pytest.raises(ValueError):
        list(read_parsed_packets(str(broken), "x"))
