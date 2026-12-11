# language: pl
@ST-XX @api
Funkcja: Obsługa błędnych żądań i wykrywanie kilku ataków jednocześnie
  Jako analityk bezpieczeństwa
  chcę dostawać czytelne błędy 4xx przy odwołaniu do nieistniejących danych lub złego pliku,
  a przy kilku atakach naraz osobny alert dla każdego z nich,
  aby nie przeoczyć żadnego incydentu.

  Import poprawnego pliku PCAP wymaga Redisa, którego suita BDD nie uruchamia.
  Sprawdzamy więc tylko odrzucenie plików, które nie są PCAP-em (walidacja przed użyciem Redisa).

  Założenia:
    Zakładając, że baza alertów jest pusta

  Szablon scenariusza: TC_BDD_10 Operacja <operacja> na nieistniejącym alercie zwraca 404 i nie zmienia bazy
    Zakładając, że w systemie istnieje alert "PORT_SCAN"
    Gdy wykonam operację <operacja> na alercie o id 999999
    Wtedy API odpowiada kodem 404
    Oraz komunikat błędu to "Alert 999999 not found."
    Oraz alert "PORT_SCAN" nadal istnieje w bazie bez zmian
    Oraz w bazie jest dokładnie 1 alert

    Przykłady:
      | operacja         |
      | odczytu          |
      | zmiany statusu   |
      | usunięcia        |

  Szablon scenariusza: TC_BDD_11 Import pliku "<plik>" (<opis>) jest odrzucany kodem 422
    Gdy prześlę do importu PCAP plik "<plik>" zawierający "<zawartość>"
    Wtedy API odpowiada kodem 422
    Oraz komunikat błędu to "Plik nie jest w formacie PCAP ani PCAPNG."
    Oraz w bazie nie ma żadnego alertu

    Przykłady:
      | plik        | opis                         | zawartość              |
      | notatki.txt | plik tekstowy                | to nie jest pcap       |
      | pusty.pcap  | pusty plik z rozszerzeniem   |                        |
      | ruch.pcap   | tekst z rozszerzeniem .pcap  | 1;10.0.0.1;10.0.0.2;80 |

  Scenariusz: TC_BDD_12 Trzy różne ataki w jednej paczce dają trzy osobne alerty
    Gdy w jednej paczce wyślę ruch:
      | atak        | źródło      | cel       | skala |
      | PORT_SCAN   | 10.1.1.1    | 10.0.0.6  | 150   |
      | BRUTE_FORCE | 203.0.113.9 | 10.0.0.22 | 40    |
      | DDOS        | (wiele)     | 10.0.0.80 | 250   |
    Wtedy analiza obejmuje 440 przepływów
    Oraz powstają alerty o tytułach:
      | tytuł                                |
      | PORT_SCAN 10.1.1.1 → 10.0.0.6        |
      | BRUTE_FORCE 203.0.113.9 → 10.0.0.22  |
      | DDOS multiple sources → 10.0.0.80    |
    Oraz każdy nowy alert ma status "NEW"
    Oraz w bazie jest dokładnie 3 alert
