# language: pl
@ST-06 @api
Funkcja: ST-06 Filtrowanie historii alertów i integralność danych
  Jako analityk bezpieczeństwa
  chcę filtrować historię alertów po statusie i dostawać ją w kolejności od najnowszych,
  a dane zwracane przez REST API mają być zawsze zgodne ze stanem bazy.

  REST API filtruje tylko po statusie i nie stronicuje. Filtr typu i priorytetu, stronicowanie (20 na stronę)
  oraz wskaźniki Dashboardu wykonuje interfejs; sprawdzają je testy UI (Playwright: TC-UI-03, TC-UI-12).

  Założenia:
    Zakładając, że baza alertów jest pusta

  Szablon scenariusza: TC_BDD_08 Filtr statusu "<status>" zwraca wyłącznie pasujące alerty w czasie poniżej 500 ms
    Zakładając, że w systemie istnieją alerty:
      | typ         | status       |
      | PORT_SCAN   | NEW          |
      | BRUTE_FORCE | RESOLVED     |
      | DDOS        | ACKNOWLEDGED |
    Gdy pobiorę z API alerty o statusie "<status>"
    Wtedy API odpowiada w czasie poniżej 500 ms
    Oraz API zwraca wyłącznie alerty typów "<typy>"
    Oraz każdy zwrócony alert ma ten sam status w bazie

    Przykłady:
      | status         | typy        |
      | NEW            | PORT_SCAN   |
      | RESOLVED       | BRUTE_FORCE |
      | ACKNOWLEDGED   | DDOS        |
      | FALSE_POSITIVE | (brak)      |

  Scenariusz: TC_BDD_09 Historia 25 alertów jest posortowana od najnowszych, a liczniki statusów są zgodne ze stanem bazy
    Zakładając, że w systemie istnieje 25 alertów skanowania portów z różnych hostów
    Oraz 3 z nich mają status "RESOLVED", a 2 status "FALSE_POSITIVE"
    Gdy pobiorę z API wszystkie alerty
    Wtedy API zwraca 25 alertów od najnowszych (malejące id i data utworzenia)
    Oraz liczby alertów według statusu wynoszą:
      | status         | liczba |
      | NEW            | 20     |
      | ACKNOWLEDGED   | 0      |
      | RESOLVED       | 3      |
      | FALSE_POSITIVE | 2      |
    Oraz suma alertów z filtrów statusu równa się liczbie wszystkich alertów
    Oraz każde zapytanie trwało poniżej 500 ms
