"""Logi NetGuard: jeden format dla całego backendu, z identyfikatorem żądania albo zadania PCAP.

Identyfikator („kontekst”) pozwala prześledzić drogę danych: wszystkie linie jednego żądania
HTTP lub jednego importu PCAP mają tę samą wartość w nawiasie kwadratowym.
Poziom ustawia zmienna LOG_LEVEL (domyślnie INFO).
"""
import logging
import os
from contextvars import ContextVar

log_context: ContextVar[str] = ContextVar("netguard_log_context", default="-")

FORMAT = "%(asctime)s %(levelname)-7s %(name)s [%(context)s] %(message)s"


class ContextFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.context = log_context.get()
        return True


def setup_logging() -> None:
    """Konfiguruje logger „netguard” (wywołanie wielokrotne nic nie zmienia)."""
    logger = logging.getLogger("netguard")
    if any(getattr(handler, "netguard", False) for handler in logger.handlers):
        return
    handler = logging.StreamHandler()
    handler.netguard = True
    handler.addFilter(ContextFilter())
    handler.setFormatter(logging.Formatter(FORMAT))
    logger.addHandler(handler)
    logger.setLevel(os.getenv("LOG_LEVEL", "INFO").upper())
