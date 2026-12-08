# NetGuard: testy BDD REST API (Cucumber)

Suita BDD jest częścią wspólnego projektu `e2e/`, a cały jej kod znajduje się w tym katalogu (`e2e/features/`).
Scenariusze są napisane w języku Gherkin po polsku i odpowiadają scenariuszom ST-01, ST-03, ST-05 i ST-06
z Planu Testów. Testują wyłącznie REST API; interfejs (Dashboard) sprawdzają testy Playwrighta w `e2e/tests/`.

## Uruchamianie

Wymagania: Node 20+ oraz środowisko Pythona z backendem w katalogu głównym projektu
(`python -m venv .venv && .venv/bin/pip install -r requirements.txt`). Przeglądarka i frontend nie są potrzebne.

```bash
cd e2e
npm install                  # jednorazowo

npm run bdd                  # wszystkie scenariusze (sam startuje i zamyka backend)
npm run bdd:dry              # sprawdza, czy każdy krok ma definicję, nic nie uruchamia
npm run bdd -- --tags "@ST-05"                  # wybrany scenariusz z Planu Testów
npm run bdd -- --tags "@ST-01 or @ST-06"        # wyrażenia logiczne na tagach
npm run bdd -- --name "TC_BDD_08"                  # po nazwie scenariusza
```

API wymaga logowania: suita loguje się sama jako `admin` (`e2e/support/auth.ts`, hasło z `NETGUARD_ADMIN_PASSWORD`
albo domyślne).

Pliki tworzone przez przebieg (żaden nie trafia do repozytorium):

| Plik | Zawartość |
|---|---|
| `e2e/features/reports/cucumber-report.html` | raport do otwarcia w przeglądarce: scenariusze, kroki, pomiary czasu |
| `e2e/features/reports/cucumber-report.json`, `cucumber-junit.xml` | ten sam wynik dla narzędzi i CI |
| `e2e/.tmp/bdd.db` | jednorazowa baza SQLite backendu, tworzona od nowa przy każdym przebiegu |

Suita używa własnego portu API (8111) i własnej bazy, więc nie koliduje z testami Playwrighta ani z Twoją instancją aplikacji.

## Cucumber a Playwright

To dwa różne narzędzia:

| | Cucumber (`@cucumber/cucumber`) | Playwright (w tej suicie) |
|---|---|---|
| Rola | **runner testów BDD**: czyta pliki `.feature` i wywołuje pasujące definicje kroków | **biblioteka**: klient HTTP (`APIRequestContext`) i asercje `expect` |
| Odpowiada na pytanie | *co* testujemy (język biznesowy) | *jak* wysłać żądanie i sprawdzić odpowiedź |

Testy BDD uruchamia Cucumber. Z Playwrighta używamy tylko klienta HTTP, bo z niego korzysta wspólna fasada API
projektu (`e2e/support/api-client.ts`). Runner Playwrighta (`npm test`) obsługuje osobną suitę UI w `tests/`.

## Jak to działa: 4 elementy

```
*.feature  ──►  steps/*.steps.ts  ──►  support/world.ts  ──►  support/api.ts (BddApi)  ──►  REST API (FastAPI + SQLite)
(Gherkin, PL)   (definicje kroków)     (stan scenariusza)      (dziedziczy ApiClient)
```

1. **Plik funkcji** (`*.feature`) opisuje zachowanie systemu:

   ```gherkin
   # language: pl
   @ST-01 @api
   Funkcja: ST-01 Wykrywanie skanowania portów
     Założenia:
       Zakładając, że baza alertów jest pusta

     Scenariusz: TC_BDD_01 Skan portów tworzy alert
       Gdy host "192.168.1.100" wyśle po 1 pakiecie na 250 różnych portów hosta "10.0.0.5"
       Wtedy powstaje dokładnie 1 nowy alert
       Oraz alert ma status "NEW" i priorytet "HIGH"
   ```

   | Gherkin PL | angielski odpowiednik | znaczenie |
   |---|---|---|
   | `Funkcja:` | Feature | opis funkcji systemu, grupuje scenariusze |
   | `Założenia:` | Background | kroki wykonywane przed każdym scenariuszem w pliku |
   | `Scenariusz:` | Scenario | jeden przypadek testowy |
   | `Szablon scenariusza:` + `Przykłady:` | Scenario Outline + Examples | jeden scenariusz uruchamiany dla każdego wiersza tabeli (`<kolumna>`) |
   | `Zakładając, że` / `Gdy` / `Wtedy` | Given / When / Then | stan początkowy / akcja / oczekiwany wynik |
   | `Oraz` / `Ale` | And / But | kontynuacja poprzedniego typu kroku |
   | `@tag` | tag | etykieta do wybierania scenariuszy (`--tags`) |

2. **Definicja kroku** (`steps/*.steps.ts`) wiąże tekst kroku z kodem przez *Cucumber Expression*.
   `{string}` łapie tekst w cudzysłowie, `{int}` liczbę całkowitą, `{word}` jedno słowo:

   ```ts
   When('host {string} wyśle po {int} pakiecie na {int} różnych portów hosta {string}',
     async function (this: NetGuardWorld, source: string, packets: number, ports: number, target: string) {
       this.lastAnalysis = await this.api.analyzeFlows(new FlowBuilder().from(source).to(target).portScan(ports))
     })
   ```

   Słowo kluczowe (`Gdy`, `Wtedy`) nie ma znaczenia przy dopasowaniu: liczy się tylko tekst kroku.
   Nawiasy `( )` i ukośnik `/` mają w Cucumber Expressions specjalne znaczenie; w kodzie poprzedź nawias
   dwoma ukośnikami wstecznymi, np. `'… od najnowszych \\(malejące id i data utworzenia)'`.

3. **World** (`support/world.ts`) to obiekt `this` w krokach. Cucumber tworzy go od nowa dla każdego scenariusza,
   więc kroki przekazują sobie dane (ostatnia odpowiedź, utworzony alert) bez zmiennych globalnych.
   `this.send(...)` wysyła dowolne żądanie, mierzy czas i zapamiętuje odpowiedź (także 4xx/5xx).

4. **Hooki** (`support/hooks.ts`) to kod wokół scenariuszy: `BeforeAll` startuje backend, `Before` usuwa alerty
   i przywraca domyślne progi detekcji (każdy scenariusz zaczyna od czystego stanu), `AfterAll` zatrzymuje backend.

## Jak dodać scenariusz

1. Dopisz scenariusz do odpowiedniego pliku `.feature` (albo utwórz nowy z nagłówkiem `# language: pl`).
   Nadaj mu identyfikator `TC_BDD_xx` i tag `@ST-xx`.
2. Uruchom `npm run bdd:dry`. Dla kroków bez definicji Cucumber wypisze gotowy szkielet kodu do wklejenia.
3. Wklej szkielet do pliku w `steps/` i uzupełnij: `this.api` (gotowe operacje REST API) albo `this.send(...)`
   (surowe żądanie, np. z błędnymi danymi). Asercje pisz przez `expect` z `@playwright/test`.
4. Uruchom `npm run bdd -- --tags "@ST-xx"` i sprawdź wynik w `reports/cucumber-report.html`.
5. Dopisz przypadek do raportu i Planu Testów.

Zasady: jeden krok to jedna czynność albo jedno sprawdzenie; kroki opisują zachowanie („powstaje 1 alert”),
nie implementację („wyślij JSON z polem…”); stan początkowy ustawiaj krokiem `Zakładając, że …`.

## Pliki

| Ścieżka | Zawartość |
|---|---|
| `cucumber.mjs` | konfiguracja: ścieżki, język, formaty raportów |
| `TC_BDD_01-02_wykrywanie_skanu_portow.feature` | TC_BDD_01, TC_BDD_02: wykrywanie skanowania portów, próg, brak duplikatów |
| `TC_BDD_03-04_przetwarzanie_strumienia_i_czas_reakcji.feature` | TC_BDD_03, TC_BDD_04: strumień 5000 przepływów, czas reakcji ≤ 3 s |
| `TC_BDD_05-07_bezpieczenstwo_i_walidacja_api.feature` | TC_BDD_05, TC_BDD_06, TC_BDD_07: walidacja i bezpieczeństwo API |
| `TC_BDD_08-09_filtrowanie_historii_i_integralnosc_danych.feature` | TC_BDD_08, TC_BDD_09: filtrowanie, kolejność, integralność danych |
| `steps/*.steps.ts` | definicje kroków (wspólne, detekcja, bezpieczeństwo, wydajność, historia) |
| `support/world.ts`, `support/hooks.ts` | World i hooki |
| `support/stack-runner.ts`, `support/env.ts` | start backendu (port 8111, baza `e2e/.tmp/bdd.db`) |
| `support/api.ts` | `BddApi`: wspólny `ApiClient` + filtr statusu, zmiana statusu, wynik analizy z detekcjami |
| `support/traffic.ts`, `support/helpers.ts` | generator ruchu normalnego, funkcje pomocnicze |
