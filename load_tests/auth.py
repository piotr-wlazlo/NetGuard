"""Token dla testów obciążeniowych: logujemy się raz i wszyscy wirtualni użytkownicy używają tego samego
(logowanie ma ostry limit prób, więc nie może się powtarzać dla każdego z nich)."""
import os

import requests


def bearer(host: str) -> dict[str, str]:
    response = requests.post(f"{host}/api/v1/auth/login", timeout=30, json={
        "username": "operator",
        "password": os.getenv("NETGUARD_OPERATOR_PASSWORD") or "netguard-operator",
    })
    response.raise_for_status()
    return {"Authorization": f"Bearer {response.json()['token']}"}
