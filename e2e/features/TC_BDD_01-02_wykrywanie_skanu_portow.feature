# language: pl
@ST-01 @api
Funkcja: ST-01 Wykrywanie skanowania portów i alert z uzasadnieniem
  Jako analityk bezpieczeństwa
  chcę, żeby skanowanie portów było wykrywane automatycznie i opisane uzasadnieniem,
  aby od razu wiedzieć, kto i co skanuje.

  Dane wejściowe to przepływy (flow) przekazywane do REST API: POST /api/v1/analysis/flows.
  Tym samym interfejsem (i_detection) Flow Processor przekazuje przepływy wyliczone z pliku PCAP;
  API nie udostępnia wysyłania samego pliku PCAP (opisane w raporcie jako ograniczenie).
  Prezentację alertu na Dashboardzie sprawdzają testy UI (Playwright: TC-UI-05, TC-UI-12), nie ta suita.

  Założenia:
    Zakładając, że system ma domyślne progi detekcji
    Oraz baza alertów jest pusta

  Scenariusz: TC_BDD_01 Skan 250 portów z hosta 192.168.1.100 tworzy alert HIGH z uzasadnieniem zapisany w bazie
    Gdy host "192.168.1.100" wyśle po 1 pakiecie na 250 różnych portów hosta "10.0.0.5"
    Wtedy analiza obejmuje 250 przepływów
    Oraz każdy przepływ zostaje wykryty jako "PORT_SCAN" metodą "rules" z priorytetem "HIGH"
    Oraz powstaje dokładnie 1 nowy alert
    Oraz alert ma status "NEW" i priorytet "HIGH"
    Oraz tytuł alertu to "PORT_SCAN 192.168.1.100 → 10.0.0.5"
    Oraz uzasadnienie alertu zawiera "[rules] PORT_SCAN: 192.168.1.100 -> 10.0.0.5"
    Oraz uzasadnienie alertu podaje liczbę przepływów 250 i pewność detekcji
    Oraz alert odczytany ponownie z bazy przez API jest identyczny

  Scenariusz: TC_BDD_02 Skan poniżej progu nie tworzy alertu, a ponowny skan nie duplikuje otwartego alertu
    Gdy host "192.168.1.100" wyśle po 1 pakiecie na 99 różnych portów hosta "10.0.0.5"
    Wtedy analiza obejmuje 99 przepływów
    Oraz nie wykryto żadnej anomalii
    Oraz nie powstał żaden alert
    Gdy host "192.168.1.100" wyśle po 1 pakiecie na 100 różnych portów hosta "10.0.0.5"
    Wtedy powstaje dokładnie 1 nowy alert
    Gdy host "192.168.1.100" wyśle po 1 pakiecie na 100 różnych portów hosta "10.0.0.5"
    Wtedy analiza wykrywa 100 przepływów typu "PORT_SCAN"
    Ale nie powstał żaden alert
    Oraz w bazie jest dokładnie 1 alert
