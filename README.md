# NetGuard

System wykrywania anomalii w ruchu sieciowym.

## Uruchomienie całego systemu (Docker)

Wymagany Docker Desktop (lub Docker Engine z Compose v2).

```bash
docker compose up --build
```

| Usługa | Adres | Opis |
|---|---|---|
| frontend | http://localhost:8080 | interfejs (nginx, build produkcyjny); `/api` przekierowane do backendu |
| backend | http://localhost:8000/docs | REST API (FastAPI), tabele tworzone przy starcie; port tylko z tego komputera |
| postgres | localhost:5433 | baza danych |
| redis | localhost:6379 | strumień pakietów |

Kolejność startu pilnują healthchecki: backend czeka na bazę i Redisa, frontend na backend.

## Logowanie i bezpieczeństwo API

| Konto | Hasło domyślne | Może |
|---|---|---|
| `admin` | `netguard-admin` | wszystko, w tym zmieniać i resetować progi oraz usuwać alerty |
| `operator` | `netguard-operator` | przeglądać, uruchamiać analizy, importować PCAP, zmieniać status alertów |

**Poza demonstracją ustaw własne hasła** zmiennymi `NETGUARD_ADMIN_PASSWORD` i `NETGUARD_OPERATOR_PASSWORD`
(np. w pliku `.env` obok `docker-compose.yml`). Backend przy starcie ostrzega w logu o hasłach domyślnych.

- Wszystkie ścieżki `/api` wymagają tokenu (`Authorization: Bearer …`) z `POST /api/v1/auth/login`; ważny 8 godzin
  (`NETGUARD_TOKEN_TTL_SECONDS`). Klucz podpisujący: `NETGUARD_SECRET_KEY`; bez niego losowany przy starcie
  kontenera, więc po restarcie trzeba zalogować się ponownie. Przy kilku instancjach musi być wspólny.
  Bez logowania działa tylko `/health` i dokumentacja `/docs`.
- Limit żądań z jednego adresu: `NETGUARD_RATE_LIMIT` (domyślnie 3000/min), logowania
  `NETGUARD_LOGIN_RATE_LIMIT` (10/min). Liczony osobno w każdym procesie. `0` wyłącza.
- Treść żądania do 10 MB (upload PCAP: 200 MB, `PCAP_MAX_BYTES`).
- Brak HTTPS: poza komputerem lokalnym trzeba postawić przed systemem serwer z certyfikatem.

## Import PCAP przez API

Analiza w tle, przez strumień Redis; alerty powstają po każdej partii flow.

```bash
TOKEN=$(curl -s -H "Content-Type: application/json" -d '{"username":"operator","password":"netguard-operator"}' \
  http://localhost:8000/api/v1/auth/login | python3 -c "import sys, json; print(json.load(sys.stdin)['token'])")
curl -H "Authorization: Bearer $TOKEN" -F "file=@data/monday_sample.pcap" "http://localhost:8000/api/v1/analysis/pcap?method=rules"
# -> 202 {"job_id": "...", "status": "queued", ...}
curl -H "Authorization: Bearer $TOKEN" http://localhost:8000/api/v1/analysis/pcap/<job_id>
# -> status: queued | processing | done | failed, liczba pakietów, detekcje wg typu, utworzone alerty
```

Limit pliku: 200 MB (`PCAP_MAX_BYTES`). Import z konsoli bez API: `docker compose exec backend python -m netguard.main`.

Zatrzymanie: `docker compose down` (dane zostają w wolumenach), pełne wyczyszczenie danych: `docker compose down -v`.

## Analiza w oknach czasowych

Progi (porty, próby, źródła) liczone są w przesuwanym oknie po czasie rozpoczęcia flow, domyślnie 60 s
(parametr `time_window_seconds` w Konfiguracji). Okna działają w obrębie jednej partii (`batch_size`),
więc atak na granicy dwóch partii liczony jest w każdej osobno.

## Logi

`docker compose logs -f backend`. W nawiasie kwadratowym jest identyfikator żądania (zwracany też w nagłówku
`X-Request-ID`) albo zadania PCAP, więc jeden import można prześledzić:

```bash
docker compose logs backend | grep "pcap-<początek job_id>"
```

Logowane są: żądania (status, czas, użytkownik, adres), logowania udane i nieudane, odmowy dostępu i limity,
przebieg importu i każdej partii detekcji, utworzone alerty, zmiany konfiguracji i błędy ze śladem stosu.
Poziom: `LOG_LEVEL`.

## Testy

```bash
.venv/bin/python -m pytest                 # backend; z Redisem i Postgresem: docker compose up -d redis postgres
cd frontend && npm test                    # interfejs
cd e2e && npm test                         # testy UI w przeglądarce (Playwright), opis w e2e/README.md
```

Testy obciążeniowe: `load_tests/README.md`.

## Pozostała konfiguracja

Konfiguracja backendu przez zmienne środowiskowe: `DATABASE_URL`, `REDIS_HOST`, `REDIS_PORT`, `NETGUARD_INIT_DB` (1 = tworzenie tabel przy starcie), `WEB_CONCURRENCY` (liczba procesów uvicorn).

Tryb deweloperski (backend i frontend uruchamiane lokalnie) opisuje `frontend/README.md`; wtedy wystarczy `docker compose up -d postgres redis`.
