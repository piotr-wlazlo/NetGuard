"""Liczenie zdarzeń w przesuwanym oknie czasowym."""
from collections import Counter, deque
from typing import Hashable, Sequence


def window_peaks(times: Sequence[float], values: Sequence[Hashable], window: float) -> list[int]:
    """Dla każdego zdarzenia zwraca największą liczbę różnych `values` w dowolnym oknie
    o długości `window` sekund, które to zdarzenie obejmuje.

    Dzięki „dowolnemu oknu” wszystkie zdarzenia należące do ataku dostają tę samą liczbę,
    a nie tylko te, które nadeszły już po przekroczeniu progu. Złożoność O(n log n).
    """
    size = len(times)
    if size == 1:
        return [1]

    order = sorted(range(size), key=times.__getitem__)
    if times[order[-1]] - times[order[0]] <= window:  # wszystko mieści się w jednym oknie
        return [len(set(values))] * size

    # liczba różnych wartości w oknie kończącym się na kolejnych zdarzeniach
    inside: Counter = Counter()
    distinct = [0] * size
    starts = [0] * size
    left = 0
    for right, index in enumerate(order):
        inside[values[index]] += 1
        while times[index] - times[order[left]] > window:
            leaving = values[order[left]]
            inside[leaving] -= 1
            if not inside[leaving]:
                del inside[leaving]
            left += 1
        distinct[right] = len(inside)
        starts[right] = left

    # maksimum po wszystkich oknach obejmujących dane zdarzenie (kolejka monotoniczna)
    peaks = [0] * size
    best: deque[int] = deque()
    right = 0
    for position, index in enumerate(order):
        while right < size and starts[right] <= position:
            while best and distinct[best[-1]] <= distinct[right]:
                best.pop()
            best.append(right)
            right += 1
        while best[0] < position:
            best.popleft()
        peaks[index] = distinct[best[0]]
    return peaks
