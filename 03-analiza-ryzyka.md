# Analiza ryzyka propozycji

Stan: koncepcja, 2026-11-26. Dotyczy wariantu B z [02-protokol.md](02-protokol.md) (drzewo kluczy
pochodnych, bez surowego ECDH). Wariant A oceniony osobno w rozdz. 7.

Ocena: P — prawdopodobieństwo, S — skutek; N niskie, Ś średnie, W wysokie. To ocena ekspercka do
dyskusji, nie wynik pomiaru.

> **Aktualizacja 2026-11-26 (po próbach na playground).** R1 był oceniony za nisko: na FW 1.3.x
> pojedynczy uczestnik wyprowadza swój klucz roboczy ponownie z `mode: "ECDH_RAW"` i liczy K poza
> modułem (N ≥ 3) — potwierdzone na instancjach (`trial/03-dev537.*`, DEV-537). R2 też potwierdzone
> (`trial/04-dev536.*`, DEV-536). R8 ma od teraz zabezpieczenie: warstwa PQ (02-protokol.md, 4.10).
> Decyzja: na 1.3 budujemy i żyjemy z tym (KO1); ochronę przed uczestnikami da KO2 na FW 1.4.

---

## 1. Co chronimy

| Aktywo | Dlaczego |
|---|---|
| Klucz wynikowy K | Ma istnieć wyłącznie w N modułach |
| Skład ceremonii | K mają dostać te moduły, o które chodziło — i żadne inne |
| Klucze sesji i robocze | Z nich powstaje K; ich sekret nie może opuścić modułu |
| Pozostałe klucze w modułach uczestników | Ceremonia nie może ich odsłonić, zmienić ani usunąć |
| Zapis ceremonii | Dowód, skąd K się wziął |

## 2. Na czym polegamy

1. Moduł robi to, co mówi referencja API: surowego Z nie oddaje bez polityki `raw_ecdh_enabled` ani
   trybu `ECDH_RAW`; wyniku HKDF z `derive` nie da się uzyskać inną drogą (zastrzeżony prefiks `encedo-`).
2. Klucz atestacyjny modułu PPA nie wychodzi z secure elementu; PKI Encedo i lista odwołań są rzetelne.
3. X448, HKDF-SHA512, SHA-256 i AEAD są bezpieczne klasycznie.
4. Link dociera do uczestników kanałem, któremu inicjator ufa, a uczestnicy naprawdę porównują odcisk.
5. Przeglądarka uczestnika wykonuje kod strony, który jest tym, czym miał być.

Punkty 4 i 5 są najsłabsze i wracają niżej.

## 3. Kto może atakować

| Kto | Co ma |
|---|---|
| Osoba z zewnątrz | sieć; ewentualnie własny, prawdziwy moduł HEM |
| Serwer serwisu (operator albo włamywacz) | wszystkie wiadomości tablicy (zaszyfrowane), metadane, możliwość gubienia i powtarzania |
| Nieuczciwy uczestnik | własny moduł, własny token, sekret linku `t`, zmodyfikowany klient |
| Zmowa uczestników | jak wyżej, kilka modułów |
| Złośliwe oprogramowanie na hoście uczestnika | token na czas ceremonii, wszystko, co widzi karta przeglądarki |
| Przyszły napastnik z komputerem kwantowym | zachowany transkrypt |

---

## 4. Rejestr ryzyk

### A. Kryptografia i protokół

| ID | Zagrożenie | P / S | Zabezpieczenie w propozycji | Co zostaje |
|---|---|---|---|---|
| R1 | Uczestnik wyjmuje K poza moduł | **Ś / W** (KO1, N ≥ 3) | Klucz sesji w trybie `ECDH`, moduł bez `raw_ecdh_enabled` — z atestacji. **Nie wystarcza:** klucz roboczy da się wyprowadzić drugi raz z `ECDH_RAW` (te same bajty), a potem surowe ECDH z kluczem sąsiedniego poddrzewa daje wejście HKDF klucza K. Potwierdzone na playground. Po fakcie widać to w podpisanym logu modułu (drugie `KEY_DERIVE` z tą samą parą KID, `KEY_DELETE`) | Zamyka F4 (DEV-537) w KO2. Na KO1 dotyczy każdego, kto ma na ścieżce klucz roboczy; N = 2 bezpieczne. Interfejs i zapis mówią, że KO1 chroni przed serwisem i osobami z zewnątrz, nie przed uczestnikami |
| R2 | **Zmowa wszystkich uczestników jednego poddrzewa** (najmniej: pary rodzeństwa): wyprowadzają ze swojego prawdziwego węzła klucz „z partnerem" programowym i ogłaszają go jako węzeł. Reszta liczy K z węzła, którego klucz prywatny zmawiający się znają | N–Ś / W | Pary widoczne przed zgodą (E6); docelowo F1 w firmware. Potwierdzone na playground: atestacja takiego klucza wygląda jak każdego innego pochodnego | Na KO1 przyćmione przez R1 (jeden uczestnik wystarcza). Zamyka F1 (DEV-536) w KO2 |
| R3 | Uczestnicy kończą z różnymi kluczami (rozdzielenie grupy) | N / Ś | Skrót transkryptu w soli każdego `derive`; przyjęcie K dopiero po N atestacjach K z N modułów składu | Tylko zatrzymanie ceremonii |
| R4 | Powtórzenie atestacji albo klucza sesji z innej ceremonii | N / Ś | `nonce` z `TH0` (losowy `cid`), `aud`, znacznik ceremonii w `descr`, `created` | — |
| R5 | Ostatni dołączający dobiera klucz sesji, żeby wpłynąć na K | N / N | Klucz z RNG modułu; dobieranie to wielokrotne `create`, a K i tak nie widać | Pomijalne |
| R6 | Podstawienie złośliwego punktu jako `pubkey` | N / Ś | Moduł odrzuca punkty niskiego rzędu i spoza krzywej | — |
| R7 | Klucz sesji / roboczy jako wyrocznia: `crypto/ecdh` z `alg`, HMAC i szyfrowanie z partnerem dają funkcje Z | N / Ś | Osobne etykiety HKDF; żadna z tych funkcji nie odtwarza wyniku `derive` | Powierzchnia do zamknięcia przez F2 |
| R8 | Zachowany transkrypt + komputer kwantowy w przyszłości → K | N dziś / W | Tablica zaszyfrowana; **warstwa PQ**: drugi sekret `S` przez HPKE z ML-KEM-768 w soli korzenia — do K potrzeba sekretu drzewa i `S` (02-protokol.md, 4.10) | Wobec osób z zewnątrz zamknięte. Uczestnicy znają `S` (`hpke/open` oddaje go przeglądarce) — wobec uczestnika z komputerem kwantowym nie. Sól jako drugi sekret: słabiej niż oba w IKM. Zamyka F5 (DEV-538) w KO2 |
| R9 | KID klucza symetrycznego (skrót sekretu) trafia do zapisu | N / N | Dla losowego klucza nic nie daje (przyjęte w DEV-501) | — |

### B. Tożsamość i skład

| ID | Zagrożenie | P / S | Zabezpieczenie w propozycji | Co zostaje |
|---|---|---|---|---|
| R10 | **Atestacja mówi „prawdziwy moduł", nie „właściwa osoba".** Ktoś z linkiem i własnym modułem zajmuje miejsce i dostaje K (nie wyjmie go, ale może go używać) | Ś / W | Stała liczba miejsc; numery modułów w tabeli; odcisk porównywany głosem; opcjonalnie zamknięta lista modułów w parametrach | Zależy od ludzi: czy porównali słowa i czy patrzyli, kto siedzi |
| R11 | Wyciek linku (poczta, podgląd linku w komunikatorze, historia przeglądarki) | Ś / W | Jak R10; sekret we fragmencie adresu nie trafia do serwera | Jak R10; razem ze złym serwerem pozwala rozdzielić grupę — odcisk to wykrywa |
| R12 | Złośliwy albo przejęty serwer | Ś / N | Nie zna `t`: nie czyta, nie wstawia, nie zajmie miejsca | Blokowanie i opóźnianie; metadane (które moduły, kiedy, skąd) |
| R13 | Uczestnik w zmowie z serwerem podrabia komunikaty innych (zna `t`) | N / W | Atestacji cudzego modułu nie podrobi: klucze robocze są ogłaszane atestacją po każdej rundzie, a K w fazie 5 | — |
| R14 | Jeden moduł na kilku miejscach; jedna osoba z kilkoma modułami | N / Ś | SKID modułu unikalny w składzie | Jedna osoba z kilkoma modułami — tylko organizacyjnie |

### C. Moduł i atestacja

| ID | Zagrożenie | P / S | Zabezpieczenie w propozycji | Co zostaje |
|---|---|---|---|---|
| R15 | Moduł z buildem R&D (ma `/api/diag/memdump`) | N / W | Wymagany `fw_cid` w atestacji (jest tylko w wydaniach produkcyjnych) | — |
| R16 | Poziom `soft` (EPA): przejęty SBC może kazać podpisać certyfikat dowolnemu kluczowi; klucz atestacyjny certyfikowany wprost przez EPA Custody CA też daje `soft` | Ś / W | Domyślnie tylko `hard`; `soft` to jawna decyzja inicjatora, widoczna dla wszystkich | Ustalone: klucz hem-playground ma taki certyfikat, więc przy `soft` symulator przechodzi jako moduł. `soft` tylko w trybie próbnym |
| R17 | Moduł z polityką `raw_ecdh_enabled` | — | Odrzucany na podstawie atestacji | PPA do ceremonii muszą być spersonalizowane bez tej polityki; ustawia się ją raz |
| R18 | Moduł odwołany albo przejęty | N / W | Listy odwołań przez attest.encedo.com (domyślnie, w ceremonii i w walidatorze zapisu) | Aktualność list (CRL ważne do 2027-11-04); w privacy mode certyfikaty CA i CRL z pki.encedo.com, sprawdzane lokalnie, attest.encedo.com nie pytany, bez rejestru wydanych certyfikatów; CRL trzymane tyle, ile pozwala pki.encedo.com (`max-age`, teraz 1 h), werdykt urządzenia tyle samo, także w procesie serwera |
| R19 | Błąd firmware albo kanał boczny w jednym z N modułów | N / W | — | K jest tak bezpieczny jak najsłabszy z N modułów. Protokół tego nie zmieni |
| R20 | Zegar modułu niezaufany | Ś / N | Świeżość wynika z `nonce`, nie z czasu | — |

### D. Strona, klient, serwer

| ID | Zagrożenie | P / S | Zabezpieczenie w propozycji | Co zostaje |
|---|---|---|---|---|
| R21 | **Przejęta strona albo złośliwy skrypt** (łańcuch dostaw, operator). Skrypt ma token: może tworzyć i wyprowadzać klucze, zapchać magazyn. Gorzej: może skłamać o wyniku sprawdzeń i posadzić użytkownika w fałszywej grupie | Ś / W | K nie wyjmie i innych kluczy nie ruszy (brak scope'ów). Statyczna paczka bez zewnętrznych skryptów, CSP, podpisane wydanie, zapis sprawdzalny niezależnym narzędziem | Zaufanie do kodu strony. Docelowo klient w Managerze (UI podpisane, serwowane z modułu) |
| R22 | Strona-podróbka | Ś / Ś | Hasło nie opuszcza przeglądarki; `auth.org` w atestacji pokaże inny adres pozostałym | Podróbka dostaje token na czas ceremonii |
| R23 | Klucz użytkownika w pamięci karty przez całą ceremonię (żeby wydać trzy tokeny z jednego hasła) | N / Ś | Tylko pamięć karty; alternatywa: pytać trzy razy albo telefon | Do decyzji |
| R24 | Nadużycie serwisu: spam ceremonii, blokowanie miejsc | Ś / N | Bramka atestacją modułu, limity na moduł, wygasanie | Dostępność |
| R25 | Prywatność: uczestnicy widzą numer modułu, firmware, sposób logowania, dane aplikacji w telefonie; serwer widzi moduł i IP | W / N | Powiedziane w interfejsie przed dołączeniem | Świadoma cena |

### E. Operacyjne

| ID | Zagrożenie | P / S | Zabezpieczenie w propozycji | Co zostaje |
|---|---|---|---|---|
| R26 | Resztki po nieudanej ceremonii; pełny magazyn kluczy w trakcie | Ś / N | Etykiety `KO …`, ekran E9, sprzątanie za zgodą | — |
| R27 | Klucze ceremonii zostawione po udanej ceremonii: z kluczy roboczych da się wyprowadzać inne klucze z tego samego sekretu grupy, z klucza sesji cały łańcuch jeszcze raz (R1 po czasie), z klucza PQ udziały `S_i` | Ś / N | Usuwane wszystkie poza K, jednym tokenem `keymgmt:del` po zapieczętowaniu | Odmowa usunięcia: strona pokazuje, co zostało |
| R28 | Scope `keymgmt:del` do sprzątania pozwala stronie usunąć dowolny klucz | N / W | Osobny token, zawsze z oknem logowania (także przy zapamiętanym haśle), które mówi wprost „any key of the module"; usuwane są tylko KID tej ceremonii | Do decyzji |
| R29 | **K to kopia, nie udział.** Przejęcie logowania do jednego modułu = pełne użycie K; z utraconego modułu K nie da się wycofać | Ś / W | Powiedziane w interfejsie (E1, E5, E8) | Cecha mechanizmu, nie błąd |
| R30 | Typ wynikowy osłabia klucz (`ECDH_RAW`; klucz HMAC, z którego moduł wydaje bajty przez `crypto/kdf`) | N / Ś | Ostrzeżenie przy wyborze; typ w parametrach widzą wszyscy | Decyzja grupy |
| R31 | Ślad na rodzica jest wielostopniowy; log PPA jest rotowany, log EPA idzie do brokera MQTT | Ś / N | Pełny łańcuch KID w zapisie ceremonii | F1 dałoby ślad w samym kluczu |
| R32 | attest.encedo.com albo PKI niedostępne w chwili ceremonii | N / Ś | Ceremonia czeka; dla PPA możliwa weryfikacja lokalna z zapamiętanym łańcuchem | — |

---

## 5. Ryzyka rezydualne — kolejność

1. **R10 / R11 — kto naprawdę siedzi przy stole.** Kryptografia kończy się na „prawdziwy moduł".
   Resztę robią ludzie: link właściwym kanałem i sześć słów głosem. Jeśli ten krok będzie klikany
   bez czytania, obcy z prawdziwym modułem wejdzie do składu.
2. **R1 / R2 — uczestnik zna K poza modułem.** Na FW 1.3 (KO1): jeden uczestnik z kluczem roboczym
   na ścieżce wystarcza (R1), zmowa pary tym bardziej (R2). Oba potwierdzone na playground. Zamykają
   F4 + F1 na FW 1.4 (KO2); do tego czasu KO1 chroni przed serwisem i osobami z zewnątrz.
3. **R21 — kod strony.** Token jest w przeglądarce, a wynik sprawdzeń pokazuje strona. K nie wycieknie,
   ale skład może zostać sfałszowany na ekranie.
4. **R29 — replikacja.** N kopii to N miejsc, w których wystarczy przejąć jedno logowanie.
5. **R16 — poziom `soft`.** Dopóki domyślnie wymagany jest `hard`, ryzyko jest wyborem inicjatora.
6. **R8 — odporność kwantowa.** Wobec osób z zewnątrz zamknięta warstwą PQ; wobec uczestników — F5.

## 6. Czego ten mechanizm nie daje

- Nie dzieli klucza i nie wymaga kworum do jego użycia.
- Nie potwierdza tożsamości osób — tylko autentyczność modułów.
- Nie pozwala dodać ani usunąć modułu po ceremonii; zmiana składu to nowa ceremonia i nowy klucz.
- Nie chroni przed uczestnikiem, który używa K w swoim module niezgodnie z umową.
- Nie działa bez sieci: strona i tablica są online (Manager jest domyślnie air-gapped — to inny tryb pracy).

## 7. Wariant A (pierścień, `ECDH_RAW`) — dla porównania

| Ryzyko | W wariancie A |
|---|---|
| R1 — uczestnik wyjmuje K | **P wysokie.** Jedno wywołanie `crypto/ecdh` bez `alg` własnym tokenem |
| nowe — K odtwarzalny po czasie | Klucz sesji zostaje, wartości pośrednie są jawne: każdy późniejszy token `keymgmt:use:<kid sesji>` na dowolnym z N modułów odtwarza K |
| R21 — przejęta strona | Skutek rośnie do wycieku K, bo strona ma token do klucza `ECDH_RAW` |
| R2 — zmowa | Bez znaczenia: zmowa nie jest potrzebna |
| R17 — moduły z `raw_ecdh_enabled` | Dopuszczalne |

W wariancie A warunek „K tylko w HEM" opiera się na uczciwości i higienie każdego z N uczestników,
bezterminowo. W wariancie B — na module i atestacji, z wyjątkiem zmowy z R2.
