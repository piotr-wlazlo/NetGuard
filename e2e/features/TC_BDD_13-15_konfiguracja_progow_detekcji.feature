# language: pl
@ST-XX @konfiguracja @api
Funkcja: Konfiguracja progów detekcji i jej wpływ na wykrywanie ataków
  Jako administrator NetGuard
  chcę zmieniać progi reguł detekcji i przywracać wartości domyślne,
  aby dopasować czułość systemu do ruchu w mojej sieci.

  Skala ataku oznacza: dla PORT_SCAN liczbę portów, dla BRUTE_FORCE liczbę prób,
  dla DDOS liczbę różnych źródeł.

  Założenia:
    Zakładając, że system ma domyślne progi detekcji
    Oraz baza alertów jest pusta

  Szablon scenariusza: TC_BDD_13 Obniżenie progu "<próg>" do <nowa wartość> sprawia, że atak "<typ>" o skali <skala> zostaje wykryty
    Gdy nastąpi atak "<typ>" o skali <skala>
    Wtedy nie powstał żaden alert
    Gdy ustawię próg "<próg>" na <nowa wartość>
    Wtedy API odpowiada kodem 200
    Oraz próg "<próg>" ma wartość <nowa wartość>
    Gdy nastąpi atak "<typ>" o skali <skala>
    Wtedy powstaje dokładnie 1 nowy alert
    Oraz alert dotyczy ataku "<typ>"

    Przykłady:
      | typ         | skala | próg                     | nowa wartość |
      | PORT_SCAN   | 60    | port_scan_min_ports      | 50           |
      | BRUTE_FORCE | 12    | brute_force_min_attempts | 10           |
      | DDOS        | 120   | ddos_min_sources         | 100          |

  Scenariusz: TC_BDD_14 Reset konfiguracji przywraca domyślne progi i ten sam atak znów nie daje alertu
    Zakładając, że próg "port_scan_min_ports" ustawiono na 50
    Gdy zresetuję konfigurację detekcji
    Wtedy API odpowiada kodem 204
    Oraz system ma domyślne progi detekcji
    Gdy nastąpi atak "PORT_SCAN" o skali 60
    Wtedy nie powstał żaden alert
    Oraz w bazie nie ma żadnego alertu

  Scenariusz: TC_BDD_15 System udostępnia spójną listę obsługiwanych typów anomalii i metod detekcji
    Gdy pobiorę listę typów anomalii
    Wtedy API odpowiada kodem 200
    Oraz lista zawiera dokładnie typy "PORT_SCAN, BRUTE_FORCE, DDOS"
    Oraz konfiguracja detekcji podaje te same typy anomalii
    Oraz konfiguracja detekcji zawiera parametry metod "common, statistical, ml"
