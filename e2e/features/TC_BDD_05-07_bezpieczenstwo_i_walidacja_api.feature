# language: pl
@ST-05 @bezpieczenstwo @api
Funkcja: ST-05 Bezpieczeństwo REST API i walidacja danych wejściowych
  Jako administrator bezpieczeństwa
  chcę, żeby API odrzucało niepoprawne i złośliwe dane kodami 4xx, nigdy błędem 500,
  aby atakujący nie mógł uszkodzić bazy ani zmienić działania detekcji.

  API wymaga logowania, ma role admin i operator oraz limit żądań. Ta suita działa jako admin i sprawdza walidację;
  kroków 1, 2 i 5 scenariusza ST-05 (oczekiwane 403 i 429) jeszcze nie obejmuje (są w tests/test_security.py).

  Założenia:
    Zakładając, że baza alertów jest pusta

  Szablon scenariusza: TC_BDD_05 Przepływ z niepoprawnym polem (<przypadek>) jest odrzucany kodem 422 bez błędu serwera
    Gdy wyślę do analizy przepływ TCP, w którym pole "<pole>" ma wartość "<wartość>"
    Wtedy API odpowiada kodem 422
    Oraz odpowiedź wskazuje błąd walidacji
    Oraz w bazie nie ma żadnego alertu

    Przykłady:
      | przypadek                 | pole             | wartość              |
      | niepoprawny adres IP      | source_ip        | 999.1.1.1            |
      | adres IP z SQL injection  | destination_ip   | 10.0.0.1' OR '1'='1  |
      | brak portu przy TCP       | destination_port | null                 |
      | port spoza zakresu        | destination_port | 70000                |
      | protokół ICMP z portami   | protocol         | ICMP                 |
      | nieznany protokół         | protocol         | SCTP                 |
      | zero pakietów             | packet_count     | 0                    |
      | koniec przed początkiem   | end_time         | 2000-01-01T00:00:00Z |
      | czas bez strefy czasowej  | start_time       | 2026-01-01T12:00:00  |

  Scenariusz: TC_BDD_06 Próby wstrzyknięcia SQL i złośliwe żądania nie naruszają bazy danych ani nie powodują błędu 500
    Zakładając, że w systemie istnieje alert "PORT_SCAN"
    Gdy wyślę żądanie GET "/api/v1/alerts?status=NEW' OR '1'='1"
    Wtedy API odpowiada kodem 422
    Gdy wyślę żądanie GET "/api/v1/alerts/1 OR 1=1"
    Wtedy API odpowiada kodem 422
    Gdy wyślę żądanie DELETE "/api/v1/alerts/1;DROP TABLE alerts"
    Wtedy API odpowiada kodem 422
    Gdy wyślę do analizy przepływ, którego nazwa źródła to "'; DROP TABLE alerts; --"
    Wtedy API odpowiada kodem 200
    Gdy wyślę do analizy uszkodzony dokument JSON
    Wtedy API odpowiada kodem 422
    Gdy wyślę do analizy 1001 przepływów w jednym żądaniu
    Wtedy API odpowiada kodem 422
    Gdy wyślę do analizy żądanie z nieznaną metodą detekcji "rules; DROP TABLE alerts"
    Wtedy API odpowiada kodem 422
    Oraz żadne z żądań nie zakończyło się błędem serwera 5xx
    Oraz alert "PORT_SCAN" nadal istnieje w bazie bez zmian
    Oraz w bazie jest dokładnie 1 alert

  Szablon scenariusza: TC_BDD_07 Zmiana konfiguracji detekcji (<przypadek>) przyjmuje tylko poprawne wartości
    Gdy wyślę zmianę konfiguracji detekcji: <treść>
    Wtedy API odpowiada kodem <kod>
    Oraz próg "port_scan_min_ports" ma wartość <próg>

    Przykłady:
      | przypadek              | treść                                                          | kod | próg |
      | wartość ujemna         | {"common": {"port_scan_min_ports": -5}}                        | 422 | 100  |
      | wartość zero           | {"common": {"port_scan_min_ports": 0}}                         | 422 | 100  |
      | tekst zamiast liczby   | {"common": {"port_scan_min_ports": "sto"}}                     | 422 | 100  |
      | nieznany parametr      | {"common": {"admin_mode": 1}}                                  | 422 | 100  |
      | nieznana sekcja        | {"admin": {"port_scan_min_ports": 1}}                          | 422 | 100  |
      | SQL injection w nazwie | {"common": {"port_scan_min_ports'; DROP TABLE alerts; --": 1}} | 422 | 100  |
      | poprawna wartość       | {"common": {"port_scan_min_ports": 50}}                        | 200 | 50   |
