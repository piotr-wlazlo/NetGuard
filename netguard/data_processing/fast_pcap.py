"""Szybki odczyt PCAP dla importu przez API.

Pełne parsowanie scapy to ok. 85 µs na pakiet i blokuje cel 5000 flow/s. Tutaj nagłówki typowych
pakietów (Ethernet/VLAN, Linux SLL, surowe IP → IPv4 → TCP/UDP/ICMP) czytamy wprost z bajtów,
a wszystko nietypowe lub ucięte oddajemy scapy, więc wynik jest taki jak z parse_packet().
"""
from datetime import datetime, timezone
from socket import inet_ntoa
from time import time
from typing import Iterator, Optional

from scapy.all import RawPcapReader, conf
from scapy.error import Scapy_Exception

from netguard.data_processing.pcap_importer import parse_packet

ETHERNET, LINUX_SLL, LINUX_SLL2 = 1, 113, 276
RAW_IP = (12, 14, 101, 228)

_SKIP = object()      # pakiet na pewno bez IPv4 z TCP/UDP/ICMP
_FALLBACK = object()  # nietypowy: niech zdecyduje scapy


def _headers(data: bytes, linktype: int):
    """(protokół, IP źródła, port źródła, IP celu, port celu) albo _SKIP / _FALLBACK."""
    size = len(data)
    if linktype == ETHERNET:
        if size < 14:
            return _FALLBACK
        ethertype, offset = data[12] << 8 | data[13], 14
        while ethertype in (0x8100, 0x88A8) and size >= offset + 4:
            ethertype, offset = data[offset + 2] << 8 | data[offset + 3], offset + 4
    elif linktype == LINUX_SLL and size >= 16:
        ethertype, offset = data[14] << 8 | data[15], 16
    elif linktype == LINUX_SLL2 and size >= 20:
        ethertype, offset = data[0] << 8 | data[1], 20
    elif linktype in RAW_IP and size >= 1 and data[0] >> 4 == 4:
        ethertype, offset = 0x0800, 0
    else:
        return _FALLBACK

    if ethertype == 0x0806:  # ARP
        return _SKIP
    if ethertype == 0x86DD:  # IPv6 niosące TCP/UDP/ICMPv6
        return _SKIP if size >= offset + 40 and data[offset + 6] in (6, 17, 58) else _FALLBACK
    if ethertype != 0x0800 or size < offset + 20 or data[offset] >> 4 != 4:
        return _FALLBACK

    header = (data[offset] & 0x0F) * 4
    total = data[offset + 2] << 8 | data[offset + 3]
    if header < 20 or total < header:
        return _FALLBACK
    if data[offset + 6] & 0x1F or data[offset + 7]:  # dalszy fragment: brak nagłówka TCP/UDP
        return _SKIP

    protocol = data[offset + 9]
    if protocol not in (1, 6, 17):
        return _SKIP
    start = offset + header
    needed = 20 if protocol == 6 else 8
    if total - header < needed or size < start + needed or (protocol == 6 and data[start + 12] >> 4 < 5):
        return _FALLBACK

    if protocol == 1 and data[start] in (13, 14, 17, 18):  # typy ICMP z dłuższym nagłówkiem
        return _FALLBACK

    source = inet_ntoa(data[offset + 12:offset + 16])
    destination = inet_ntoa(data[offset + 16:offset + 20])
    if protocol == 1:
        return "ICMP", source, None, destination, None
    return ("TCP" if protocol == 6 else "UDP",
            source, data[start] << 8 | data[start + 1],
            destination, data[start + 2] << 8 | data[start + 3])


def _slow(data: bytes, linktype: int, timestamp: float, source_type: str, source_name: str) -> Optional[dict]:
    layer = conf.l2types.num2layer.get(linktype, conf.raw_layer)
    try:
        packet = layer(data)
    except Exception:
        packet = conf.raw_layer(data)
    packet.time = timestamp
    return parse_packet(packet, source_type, source_name)


def read_parsed_packets(file_path: str, source_name: str, source_type: str = "pcap") -> Iterator[Optional[dict]]:
    """Dla każdego rekordu pliku zwraca słownik jak parse_packet() albo None (pakiet pomijany)."""
    try:
        with RawPcapReader(file_path) as reader:
            for data, meta in reader:
                if hasattr(meta, "sec"):  # pcap
                    linktype = reader.linktype
                    fraction = meta.usec // 1000 if reader.nano else meta.usec
                    timestamp = meta.sec + fraction / 1e6
                else:  # pcapng
                    linktype = meta.linktype
                    timestamp = time() if meta.tshigh is None else ((meta.tshigh << 32) + meta.tslow) / meta.tsresol

                parsed = _headers(data, linktype)
                if parsed is _SKIP:
                    yield None
                elif parsed is _FALLBACK:
                    yield _slow(data, linktype, timestamp, source_type, source_name)
                else:
                    protocol, source_ip, source_port, destination_ip, destination_port = parsed
                    yield {
                        "source_type": source_type,
                        "source_name": source_name,
                        "protocol": protocol,
                        "source_ip": source_ip,
                        "source_port": source_port,
                        "destination_ip": destination_ip,
                        "destination_port": destination_port,
                        "timestamp": datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat(timespec="microseconds"),
                        "packet_length": len(data),
                    }
    except FileNotFoundError as error:
        raise FileNotFoundError(f"File {file_path} not found.") from error
    except (OSError, Scapy_Exception) as error:
        raise ValueError(f"Could not read file {file_path}: {error}") from error
