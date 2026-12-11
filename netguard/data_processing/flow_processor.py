from collections import OrderedDict
from datetime import datetime
from itertools import count

from netguard.model import NetworkFlow


def finish_flow(flow: dict) -> NetworkFlow:
    flow["duration_ms"] = (flow["end_time"] - flow["start_time"]).total_seconds() * 1000
    return NetworkFlow(**flow)

def extract_flow(packets, idle_timeout=60):
    if idle_timeout <= 0:
        raise ValueError("Idle timeout must be greater than zero.")

    flows = {}
    # Klucze otwartych flow ułożone od najdawniej aktywnego, z numerem utworzenia jako wartością.
    # Pakiety przychodzą posortowane po czasie, więc przeterminowane flow są zawsze na początku
    # i nie trzeba przy każdym pakiecie przeglądać wszystkich otwartych.
    by_activity = OrderedDict()
    sequence = count()
    latest_timestamp = None

    for packet in packets:
        if packet is None:
            continue

        timestamp = packet["timestamp"]
        if isinstance(timestamp, str):
            timestamp = datetime.fromisoformat(timestamp)

        if latest_timestamp is not None and timestamp < latest_timestamp:
            raise ValueError("Packets must be ordered by timestamp.")

        latest_timestamp = timestamp

        expired = []

        while by_activity:
            oldest = next(iter(by_activity))

            if (timestamp - flows[oldest]["end_time"]).total_seconds() <= idle_timeout:
                break

            expired.append((by_activity.pop(oldest), oldest))

        # flow przeterminowane w tym samym momencie wychodzą w kolejności utworzenia
        for _, key in sorted(expired):
            yield finish_flow(flows.pop(key))

        source = (packet["source_ip"], packet["source_port"])
        destination = (packet["destination_ip"], packet["destination_port"])
        endpoints = frozenset((source, destination))

        key = (
            packet["source_type"],
            packet["source_name"],
            packet["protocol"],
            endpoints
        )

        if key not in flows:
            flows[key] = {
                "source_type": packet["source_type"],
                "source_name": packet["source_name"],
                "source_ip": packet["source_ip"],
                "destination_ip": packet["destination_ip"],
                "source_port": packet["source_port"],
                "destination_port": packet["destination_port"],
                "protocol": packet["protocol"],
                "packet_count": 0,
                "byte_count": 0,
                "start_time": timestamp,
                "end_time": timestamp,
                "duration_ms": 0
            }
            by_activity[key] = next(sequence)
        else:
            by_activity.move_to_end(key)

        flow = flows[key]
        flow["packet_count"] += 1
        flow["byte_count"] += packet["packet_length"]

        flow["start_time"] = min(flow["start_time"], timestamp)
        flow["end_time"] = max(flow["end_time"], timestamp)

    for flow in flows.values():
        yield finish_flow(flow)