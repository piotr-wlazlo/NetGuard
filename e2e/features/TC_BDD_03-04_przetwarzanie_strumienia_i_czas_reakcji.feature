# language: pl
@ST-03 @wydajnosc @api
Funkcja: ST-03 Przetwarzanie strumienia przepływów i czas reakcji na atak
  Jako operator platformy
  chcę, żeby NetGuard przetwarzał ciągły strumień przepływów bez utraty danych i zgłaszał atak w ciągu 3 s,
  aby system reagował na zagrożenia w czasie rzeczywistym.

  Scenariusze sprawdzają kompletność przetwarzania i czas reakcji dla pojedynczego klienta API.
  Wymaganie przepustowości (12.1: 5000 flow/s przez 300 s) nie jest weryfikowane przez tę suitę:
  należy do testu obciążeniowego w perf-eval-suite (Locust), bo Cucumber nie jest generatorem obciążenia.

  Założenia:
    Zakładając, że system ma domyślne progi detekcji
    Oraz baza alertów jest pusta

  Scenariusz: TC_BDD_03 Strumień 5000 przepływów ruchu normalnego jest przetworzony w całości, bez fałszywych alarmów, każda paczka w czasie do 3 s
    Gdy wyślę 5 paczek ruchu normalnego po 1000 przepływów
    Wtedy każda paczka została przyjęta z kodem 200
    Oraz system przetworzył łącznie 5000 przepływów
    Oraz ruch normalny nie wygenerował żadnej detekcji ani alertu
    Oraz przetworzenie każdej paczki trwało nie dłużej niż 3 s

  Scenariusz: TC_BDD_04 Skanowanie portów ukryte w strumieniu ruchu normalnego jest dostępne jako alert w czasie do 3 s
    Zakładając, że system przetworzył 2 paczki ruchu normalnego po 1000 przepływów
    Gdy w kolejnej paczce 850 przepływów ruchu normalnego host "198.51.100.23" skanuje 150 portów hosta "192.168.100.7"
    Wtedy alert "PORT_SCAN 198.51.100.23 → 192.168.100.7" jest dostępny w API w czasie nie dłuższym niż 3 s od wysłania paczki
    Oraz w tej paczce wykryto wyłącznie przepływy atakującego
