import logging
from itertools import batched
from time import monotonic
from typing import Iterable, Iterator

from sqlmodel import Session

from netguard.detection.config import load_parameters
from netguard.detection.detectors.base import DetectionStrategy
from netguard.detection.detectors.ml import IsolationForestDetector
from netguard.detection.detectors.rules import RulesDetector
from netguard.detection.detectors.statistical import StatisticalDetector
from netguard.data_processing.flow_processor import extract_flow
from netguard.model.detection import Detection
from netguard.persistence import save_flows

log = logging.getLogger(__name__)

STRATEGIES = {s.name: s for s in (RulesDetector, StatisticalDetector, IsolationForestDetector)}


def build_strategy(method: str, session: Session) -> DetectionStrategy:
    if method not in STRATEGIES:
        raise ValueError(f"Unknown detection method: {method}.")
    return STRATEGIES[method](load_parameters(session, method))


class DetectionEngine:
    def __init__(self, strategy: DetectionStrategy, session: Session):
        self.strategy = strategy
        self.session = session

    def detect(self, packets: Iterable[dict]) -> Iterator[Detection]:
        for detections in self.detect_batches(packets):
            yield from detections

    def detect_batches(self, packets: Iterable[dict]) -> Iterator[list[Detection]]:
        """Jak detect(), ale oddaje detekcje partiami, zaraz po zapisaniu każdej z nich."""
        params = load_parameters(self.session, self.strategy.name)
        for number, batch in enumerate(batched(extract_flow(packets), int(params["batch_size"])), start=1):
            started = monotonic()
            save_flows(self.session, batch)
            detections = self.strategy.detect_anomalies(batch)
            self.session.add_all(detections)
            self.session.commit()
            log.info("batch %d: method=%s flows=%d detections=%d saved in %d ms", number,
                     self.strategy.name, len(batch), len(detections), (monotonic() - started) * 1000)
            yield detections
