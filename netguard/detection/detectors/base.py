from collections import defaultdict
from typing import Protocol, Sequence
from netguard.detection.windows import window_peaks
from netguard.domain import AnomalyType, Severity
from netguard.model.detection import Detection
from netguard.model.network_flow import NetworkFlow


class DetectionStrategy(Protocol):
    name: str
    params: dict[str, float]

    def detect_anomalies(self, flows: Sequence[NetworkFlow]) -> list[Detection]: ...

DEFAULT_WINDOW_SECONDS = 60.0


class FlowBatchStats:
    """Statystyki partii flow liczone w przesuwanym oknie czasowym (po `start_time`).

    Dla każdego flow: ile różnych portów celu, prób na tę samą usługę i różnych źródeł
    przypadło na jedno okno, w którym ten flow się znalazł.
    """

    def __init__(
        self,
        flows: Sequence[NetworkFlow],
        small_flow_packets: int = 3,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
    ):
        self.small_flow_packets = small_flow_packets
        self.window_seconds = window_seconds
        self._ports: dict[int, int] = {}
        self._attempts: dict[int, int] = {}
        self._sources: dict[int, int] = {}

        by_pair: dict[tuple, list[NetworkFlow]] = defaultdict(list)
        by_service: dict[tuple, list[NetworkFlow]] = defaultdict(list)
        by_destination: dict[str, list[NetworkFlow]] = defaultdict(list)
        for f in flows:
            by_destination[f.destination_ip].append(f)
            if f.destination_port is not None:
                by_pair[(f.source_ip, f.destination_ip)].append(f)
                by_service[(f.source_ip, f.destination_ip, f.destination_port)].append(f)

        times = {id(f): f.start_time.timestamp() if f.start_time else 0.0 for f in flows}

        def measure(groups, value_of, target: dict[int, int]) -> None:
            for members in groups.values():
                peaks = window_peaks(
                    [times[id(f)] for f in members], [value_of(f) for f in members], window_seconds
                )
                target.update(zip(map(id, members), peaks))

        measure(by_pair, lambda f: f.destination_port, self._ports)
        measure(by_service, id, self._attempts)  # każda próba liczy się osobno
        measure(by_destination, lambda f: f.source_ip, self._sources)

    @classmethod
    def from_params(
        cls,
        flows: Sequence[NetworkFlow],
        params: dict[str, float],
        context: Sequence[NetworkFlow] | None = None,
    ) -> "FlowBatchStats":
        """Statystyki dla `flows`, liczone razem z `context` (np. flow z poprzedniej partii)."""
        if context:
            known = {id(f) for f in context}
            flows = [*context, *(f for f in flows if id(f) not in known)]
        return cls(
            flows,
            int(params.get("small_flow_packets", 3)),
            float(params.get("time_window_seconds", DEFAULT_WINDOW_SECONDS)),
        )

    def ports_in_window(self, flow: NetworkFlow) -> int:
        return self._ports.get(id(flow), 0)

    def attempts_in_window(self, flow: NetworkFlow) -> int:
        return self._attempts.get(id(flow), 0)

    def sources_in_window(self, flow: NetworkFlow) -> int:
        return self._sources.get(id(flow), 0)

    def is_small(self, flow: NetworkFlow) -> bool:
        return (flow.packet_count or 0) <= self.small_flow_packets

    def classify(self, flow: NetworkFlow, params: dict[str, float]) -> tuple[AnomalyType, float] | None:
        has_port = flow.destination_port is not None
        checks = [
            # wiele różnych portów na jednym hoście, krótkie flow
            (AnomalyType.PORT_SCAN, has_port and self.is_small(flow),
             self.ports_in_window(flow) / params["port_scan_min_ports"]),

            # wiele połączeń na ten sam host:port z jednego źródła
            (AnomalyType.BRUTE_FORCE, has_port,
             self.attempts_in_window(flow) / params["brute_force_min_attempts"]),

            # wiele różnych źródeł na jeden host docelowy
            (AnomalyType.DDOS, True,
             self.sources_in_window(flow) / params["ddos_min_sources"])
        ]
        for anomaly_type, applies, ratio in checks:
            if applies and ratio >= 1.0:
                return anomaly_type, ratio
        return None


def severity_from_score(score: float) -> Severity:
    if score >= 0.85:
        return Severity.CRITICAL
    if score >= 0.65:
        return Severity.HIGH
    if score >= 0.40:
        return Severity.MEDIUM
    return Severity.LOW


def make_detection(
    flow: NetworkFlow,
    method: str,
    anomaly_type: AnomalyType,
    confidence: float,
    explanation: str,
) -> Detection:
    confidence = round(max(0.01, min(0.99, confidence)), 4)
    return Detection(
        flow_id=flow.id,
        detection_method=method,
        is_anomaly=True,
        anomaly_type=anomaly_type.value,
        confidence=confidence,
        severity=severity_from_score(confidence).value,
        explanation=explanation,
    )