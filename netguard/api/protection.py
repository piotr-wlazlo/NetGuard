"""Podstawowa ochrona przed nadużyciami: limit liczby żądań z jednego adresu i limit rozmiaru treści.

Limit żądań to „wiadro z żetonami” trzymane w pamięci procesu. Przy kilku procesach (WEB_CONCURRENCY)
każdy liczy osobno, więc faktyczny limit jest odpowiednio wyższy.

Zmienne środowiskowe (żądania na minutę z jednego adresu, 0 wyłącza):
  NETGUARD_RATE_LIMIT        wszystkie ścieżki /api (domyślnie 3000, chwilowo do 300 naraz)
  NETGUARD_LOGIN_RATE_LIMIT  logowanie, czyli zgadywanie haseł (domyślnie 10)
"""
import os
from threading import Lock
from time import monotonic

MAX_BODY_BYTES = 10 * 1024 * 1024  # poza uploadem PCAP, który ma własny, strumieniowy limit
MAX_TRACKED_CLIENTS = 10_000


class RateLimiter:
    def __init__(self, per_minute: int, burst: int):
        self.rate = per_minute / 60
        self.burst = burst
        self.buckets: dict[str, tuple[float, float]] = {}
        self.lock = Lock()

    def retry_after(self, client: str) -> float:
        """0, gdy żądanie może przejść; inaczej liczba sekund do następnego wolnego żetonu."""
        if not self.rate:
            return 0
        with self.lock:
            now = monotonic()
            tokens, seen = self.buckets.get(client, (self.burst, now))
            tokens = min(self.burst, tokens + (now - seen) * self.rate)
            if len(self.buckets) >= MAX_TRACKED_CLIENTS and client not in self.buckets:
                self.buckets.clear()
            if tokens < 1:
                self.buckets[client] = (tokens, now)
                return (1 - tokens) / self.rate
            self.buckets[client] = (tokens - 1, now)
            return 0


def build_limiters() -> tuple[RateLimiter, RateLimiter]:
    api = int(os.getenv("NETGUARD_RATE_LIMIT", "3000"))
    login = int(os.getenv("NETGUARD_LOGIN_RATE_LIMIT", "10"))
    return RateLimiter(api, burst=max(10, api // 10)), RateLimiter(login, burst=max(1, login))
