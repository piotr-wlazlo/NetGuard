"""Analiza ruchu w przesuwanych oknach czasowych."""
import random

from netguard.detection.config import DEFAULT_PARAMETERS
from netguard.detection.detectors.rules import RulesDetector
from netguard.detection.windows import window_peaks
from tests.conftest import make_flow

DAY = 86_400


def detect(flows, **overrides):
    params = {**DEFAULT_PARAMETERS["common"], **overrides}
    return RulesDetector(params).detect_anomalies(flows)


def brute_force(attempts, spacing):
    return [make_flow(sport=40000 + i, dport=22, offset=i * spacing) for i in range(attempts)]


def test_attempts_spread_over_days_are_not_brute_force():
    assert detect(brute_force(20, DAY)) == []


def test_attempts_within_window_are_all_flagged():
    detections = detect(brute_force(20, 3))  # 57 s od pierwszej do ostatniej

    assert len(detections) == 20
    assert {d.anomaly_type for d in detections} == {"BRUTE_FORCE"}
    assert "60 s window" in detections[0].explanation


def test_slow_port_scan_stays_below_threshold():
    flows = [make_flow(dport=port, offset=port * 2, packets=1) for port in range(1, 151)]

    assert detect(flows) == []
    assert len(detect(flows, time_window_seconds=600)) == 150


def test_only_burst_is_flagged_not_earlier_attempts():
    burst = brute_force(25, 1)
    earlier = [make_flow(sport=50000 + i, dport=22, offset=-DAY * (i + 1)) for i in range(5)]

    detections = detect(earlier + burst)

    assert len(detections) == 25


def test_sources_are_counted_per_window():
    sources = [make_flow(src=f"10.1.0.{i + 1}", offset=i * 10) for i in range(10)]

    assert detect(sources, ddos_min_sources=8) == []  # w 60 s mieści się 7 źródeł
    assert len(detect(sources, ddos_min_sources=7)) == 10


def test_window_peaks_matches_brute_force_definition():
    for seed in range(200):
        rng = random.Random(seed)
        size = rng.randint(1, 30)
        window = rng.choice([1, 5, 20])
        times = [rng.randint(0, 60) for _ in range(size)]
        values = [rng.randint(0, 6) for _ in range(size)]

        def distinct_in(end):
            return len({v for t, v in zip(times, values) if end - window <= t <= end})

        expected = [max(distinct_in(end) for end in times if t <= end <= t + window) for t in times]

        assert window_peaks(times, values, window) == expected, f"seed={seed}"


def test_context_adds_to_the_counts_of_analyzed_flows():
    earlier = brute_force(15, 1)
    current = [make_flow(sport=50000 + i, dport=22, offset=20 + i) for i in range(10)]
    detector = RulesDetector(DEFAULT_PARAMETERS["common"])

    assert detector.detect_anomalies(current) == []
    assert len(detector.detect_anomalies(current, context=earlier)) == 10
