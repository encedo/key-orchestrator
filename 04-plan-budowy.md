# Plan budowy — Key Orchestrator v0

Stan 2026-11-26: **kroki 0–6 wykonane.** Zostaje wystawienie na serwerze (DNS, certyfikat, dostęp)
i test ręczny.

| Krok | Wynik |
|---|---|
| 0 | hem-sdk-js `be0a849` na `main`: tryb `ECDH_RAW`, 72/72 testy |
| 1 | Pięć instancji zainicjalizowanych z `policy: []`; sonda: [trial/02-probe.out.txt](trial/02-probe.out.txt) |
| 2 | DEV-537 i DEV-536 potwierdzone na playground ([03](trial/03-dev537.out.txt), [04](trial/04-dev536.out.txt)), komentarze w Jirze |
| 3 | Ceremonie bez przeglądarki N = 2, 3, 5 (N = 5: 24 s, 6 logowań, z czego 5 bez okna); 16 testów rdzenia; dwa przypadki negatywne ([06](trial/06-negative.out.txt)) |
| 4 | Serwer z bramką; ceremonia przez HTTP w 14 s ([07](trial/07-ceremony-http.out.txt)) |
| 5 | Strona; ceremonia na 5 kartach w headless Chrome, bez błędów konsoli; zrzuty w [trial/shots/](trial/shots/) |
| 6 | Dockerfile, compose, nginx, `deploy/deploy.sh`, workflow Actions; dokumenty 02, 03, README |

Czego nie sprawdziłem: obrazu Dockera (brak Dockera na tej maszynie), widoku na telefonie, jasnego
motywu strony, logowania telefonem (wyłączone), fizycznych PPA.

Plan sprzed budowy — bez zmian poniżej.
Podstawa: decyzje D1–D10 z [README](README.md), protokół z [02-protokol.md](02-protokol.md),
ekrany z [01-flow-ui.md](01-flow-ui.md).

Ustalenia wdrożeniowe: adres `orchestrator.encedo.com`; Node w kontenerze, TLS robi serwer przed nim;
pierwsze wystawienie na maszynie, na której działa attest.encedo.com; docelowo obraz budowany w
GitHub Actions i każdy może postawić własną instancję.

---

## 0. Dlaczego atestacja nie wystarcza przy N ≥ 3

Założenie jest prawdziwe: klucze sesji nie mają trybu `ECDH_RAW`, moduły nie mają polityki
`raw_ecdh_enabled`, więc **z rekordu, który atestujemy, surowego ECDH zrobić się nie da**.

To, co umknęło: klucz roboczy nie jest rekordem, tylko **wartością, którą właściciel modułu może
wytworzyć drugi raz**.

| Klucz | Skąd się bierze | Czy da się go zrobić ponownie |
|---|---|---|
| Klucz sesji (`create`) | z generatora losowego modułu | nie — drugi `create` da inny klucz |
| Klucz roboczy (`derive`) | HKDF z (klucz sesji w module, **jawny** klucz publiczny partnera, **jawna** sól) | tak — te same dane wejściowe dają te same bajty, za każdym razem |

`derive` przyjmuje przy tym dowolny `mode`, w tym `ECDH_RAW` (DEV-520), a tryb nie wchodzi do HKDF —
info to samo `encedo-derive:v1:curve448`. Tryb `ECDH_RAW` na kluczu działa niezależnie od polityki modułu.

### Przykład: N = 3, drzewo ((1, 2), 3)

Przebieg uczciwy u uczestnika 1:

1. `create` → klucz sesji `M1` (tryb `ECDH`), atestacja: `modes: ["ECDH"]`.
2. `derive(kid = M1, pubkey = pub(M2), type = CURVE448, hkdf_salt = sól)` → klucz roboczy `w12`,
   atestacja: `modes: ["ECDH"]`, `derived: true`.
3. `derive(kid = w12, pubkey = pub(M3), type = <typ wynikowy>, hkdf_salt = sól korzenia)` → K.

Wszystkie atestacje są prawdziwe. Następnie — po ceremonii albo w jej trakcie — uczestnik 1, na własnym
module, własnymi tokenami:

| # | Wywołanie | Wynik |
|---|---|---|
| 1 | `DELETE /api/keymgmt/delete/<kid w12>` | potrzebne tylko dlatego, że ten sam KID nie może istnieć dwa razy (409) |
| 2 | `derive(kid = M1, pubkey = pub(M2), type = CURVE448, hkdf_salt = sól, mode = "ECDH_RAW")` | **ten sam klucz prywatny `w12`, ten sam KID**, ale z flagą raw |
| 3 | `POST /api/crypto/ecdh {kid: w12, pubkey: pub(M3)}` bez `alg` | 200 i surowe Z = X448(`w12`, pub(M3)) — to jest wejście HKDF klucza K |
| 4 | programowo: HKDF-SHA512(Z, sól korzenia, `encedo-derive:v1:<typ>`) | **K poza modułem** |

Żadne z naszych sprawdzeń tego nie łapie: atestacja `w12` z kroku 2 uczciwego przebiegu opisywała
rekord, który w tamtej chwili istniał i nie miał raw. Bliźniak powstał później. Atestacja nie umie
powiedzieć „ten klucz prywatny nie istnieje i nie powstanie w tym module pod innymi flagami".

Kto może, kto nie:

| Kto | Dlaczego |
|---|---|
| N = 2, obaj | **nie** — K = `derive(M1, pub(M2))`; do Z potrzebny byłby raw na `M1`, a klucza z `create` nie da się zrobić drugi raz |
| N = 3, uczestnicy 1 i 2 | **tak** — mają `w12`, które da się odtworzyć |
| N = 3, uczestnik 3 | **nie** — pod K ma tylko swój klucz sesji |
| N = 5 | 1–4 tak, 5 nie |

Usuwanie kluczy sesji po ceremonii niczego nie zmienia (nieuczciwy zrobi kroki 1–4 wcześniej albo
nie usunie). Na 1.3.x zostaje tylko wykrycie po fakcie: podpisany log modułu ma dodatkowe
`KEY_DELETE` i drugie `KEY_DERIVE` z tą samą parą KID — pod warunkiem, że uczestnik log pokaże.

Stan pewności: wynika z kodu firmware (`api_keymgmt.c:2072`, `2248`; `api_crypto.c:2919`) i z
referencji API. **Na instancji jeszcze niewykonane — to krok 2.**

### Co to zmienia

- D1 (drzewo) zostaje, z innym uzasadnieniem: na 1.3.x oba warianty chronią przed serwerem i osobami
  z zewnątrz, żaden przed uczestnikiem przy N ≥ 3. Drzewo da się domknąć zmianą w firmware, pierścienia nie.
- v0 mówi w interfejsie i w zapisie ceremonii, jaki poziom daje: na FW 1.3 „chronione przed serwisem
  i osobami z zewnątrz"; „także przed uczestnikami" dopiero, gdy wszystkie moduły atestują firmware z F4 i F1.

| # | Zgłoszenie | Zmiana | Co zamyka |
|---|---|---|---|
| F4 | [DEV-537](https://encedo.atlassian.net/browse/DEV-537) | Tryb raw wchodzi do wyprowadzenia (inne info HKDF dla celu z `ECDH_RAW`); klucze bez raw nie zmieniają wartości | pojedynczego uczestnika |
| F1 | [DEV-536](https://encedo.atlassian.net/browse/DEV-536) | Atestacja operacji: `derive` / `create` zwraca JWT z rodzicem, kluczem partnera i solą | zmowę pary; przy okazji jedno logowanie zamiast 2 + ⌈log₂ N⌉ |

---

## 1. Co powstaje

```
hem-keys-orchestrator/
  core/ko1.mjs        rdzeń protokołu: parametry, skróty TH0–TH2, drzewo, sole, odcisk,
                      szyfrowanie tablicy, polityka przyjmowania atestacji
  core/ceremony.mjs   silnik uczestnika — ten sam kod w przeglądarce i w próbie bez przeglądarki
  app/                strona statyczna (HTML + CSS + moduły JS), bez frameworka i bez kroku budowania
  server/server.mjs   serwer: pliki strony + API skrzynki kontaktowej; bez zależności npm
  vendor/hem-sdk/     kopia hem-sdk-js w wersji po kroku 0
  trial/              próba na orch-key1…5: adresy, skrypt, wyniki
  deploy/             Dockerfile, compose.yaml, nginx/orchestrator.encedo.com.conf, deploy.sh
```

**Serwer (skrzynka kontaktowa).** Jeden proces Node, stan w pamięci, ceremonia żyje najwyżej 12 h.

| Wywołanie | Co robi |
|---|---|
| `GET /api/v1/gate` | wydaje `nonce` do atestacji modułu |
| `POST /api/v1/c` | otwiera ceremonię (N miejsc), zajmuje miejsce 1 — wymaga atestacji modułu |
| `POST /api/v1/c/<cid>/join` | zajmuje kolejne miejsce — wymaga atestacji modułu; zwraca żeton miejsca |
| `POST /api/v1/c/<cid>/msg` | dokłada zaszyfrowaną wiadomość (żeton miejsca) |
| `GET /api/v1/c/<cid>/msgs?after=` | oddaje szyfrogramy od podanego numeru; czeka do 25 s, gdy nic nowego |

Serwer widzi szyfrogramy, numery miejsc, czasy i SKID modułu przy wejściu. Treści nie czyta (klucz
tablicy pochodzi z fragmentu linku). Konfiguracja ze zmiennych środowiska: adres publiczny, port,
adres usługi atestacji, limit miejsc (16), zgoda na tryb próbny.

**Strona.** Ekrany E1–E9 z 01-flow-ui.md w stylu Managera. W pełni statyczna, z konfigurowalnym
adresem skrzynki — ta sama paczka nadaje się później do przypięcia w IPFS (D7).

**Autoryzacja — jedno okno modalne.** Każde wejście po token przechodzi przez jedną funkcję
(`authorize(scope, powód)`) i jedno okno: co strona chce zrobić, jakim scope'em, na jak długo.
W v0 czynne jest hasło. Ścieżka telefonu jest przewidziana w kodzie i w oknie od początku: wybór
metody, stan „zatwierdź w telefonie", anulowanie, odmowa, upływ czasu — nieczynna do czasu włączenia.
Silnik uczestnika nie wie, jaką metodą token powstał.

**Silnik uczestnika.** Tokeny brane tuż przed użyciem i tylko na dany krok: `keymgmt:gen`
(+ `keymgmt:use:<kid>` do atestacji). Po zapieczętowaniu — usunięcie kluczy roboczych (D5).

**Wdrożenie.** Kontener słucha HTTP na `127.0.0.1:<port>`; TLS, limity i logowanie robi serwer przed
nim. Na maszynie attest.encedo.com jest to nginx na hoście (attest działa tam w Dockerze na
`127.0.0.1:8080`) — konfiguracja `orchestrator.encedo.com` powstaje na wzór tamtej. Kontener nie
zakłada nginx: działa tak samo za haproxy czy czymkolwiek innym.

---

## 2. Kolejność

Każdy krok kończy się czymś, co da się sprawdzić; wyniki prób trafiają do `trial/`.

| # | Krok | Wynik |
|---|---|---|
| 0 | **hem-sdk-js.** Lokalna kopia jest 8 commitów za `origin/main` i woła stare ścieżki attest.encedo.com (`/v1/validate` → dziś 404, aktualne `/v1/device/*`). Aktualizacja do `origin/main`, potem dopisanie trybu `ECDH_RAW` (brak go także na `origin/main`): tabela trybów, filtr wyszukiwania, opisy, typy, testy, paczka przeglądarkowa, dokumentacja — commit i push na `main` | SDK zgodne z firmware w tym punkcie |
| 1 | Inicjalizacja pięciu instancji (hasła z testera, **bez** `raw_ecdh_enabled`). Sonda API: `create` X448, `derive` → X448 z `return_pubkey`, zgodność z własnym wyliczeniem, atestacja klucza sesji / roboczego / wynikowego, werdykt usługi atestacji | Tabela: co playground naprawdę zwraca (poziom, `fw_cid`, SKID, tryby) |
| 2 | Dwa ataki na instancjach: bliźniak raw (pkt 0) i zmowa pary. **Tu przerwa i raport** | Potwierdzenie albo obalenie, z zapisem wywołań |
| 3 | Rdzeń + silnik; pełna ceremonia bez przeglądarki dla N = 2, 3, 5. Testy negatywne: podmieniony skład → różne klucze i zatrzymanie; moduł z polityką raw → odrzucony; brakująca atestacja → zatrzymanie | Zapis ceremonii, wpisy `KEY_DERIVE` w logach modułów |
| 4 | Serwer skrzynki z bramką; ta sama ceremonia przez HTTP | Serwer działa lokalnie |
| 5 | Strona z oknem autoryzacji; przejście pięcioma kartami na pięciu instancjach, zrzuty ekranów | Gotowe do testu ręcznego |
| 6 | `deploy/` + instrukcja; poprawka dokumentów 02, 03 i strony koncepcji o wyniki i o pkt 0 | Komplet do wystawienia |

---

## 3. Co playground wymusza w trybie próbnym

Z README playground i odpowiedzi instancji — do potwierdzenia w kroku 1:

| Fakt | Skutek |
|---|---|
| Wszystkie moduły playground podpisują atestacje jednym kluczem | Sprawdzenie „jeden moduł = jedno miejsce" (SKID) nie działa; w trybie próbnym wyłączone i oznaczone w interfejsie |
| Certyfikat tego klucza jest z EPA Custody CA, a symulator wpisuje do tokenu `assurance: "hard"` (bo `hwv` to PPA) | Poziom bierzemy z weryfikacji łańcucha, nie z tokenu — tak jak w protokole |
| SKID klucza playground jest znany | Ceremonia właściwa z EPA musi ten SKID **odrzucać**; inaczej każdy dołączy modułem, którego klucze czyta administrator serwera |
| W bloku `device` symulatora nie widać `fw_cid` | W trybie próbnym brak `fw_cid` nie zatrzymuje |

---

## 4. Decyzje D1–D10 w planie

| # | Ustalenie | Jak wchodzi do v0 |
|---|---|---|
| D1 | Drzewo | Tylko drzewo; pierścień zostaje w dokumencie jako porównanie |
| D2 | Ślad wielokrotny, pełny log | Zapis ceremonii ma cały łańcuch KID i wszystkie atestacje |
| D3 | PPA i EPA, playground próbnie; wybiera inicjator | Trzy pola wyboru przy otwarciu; playground osobno, z ostrzeżeniem |
| D4, D10 | Atestować wszystko | Klucz sesji, każdy klucz roboczy, klucz wynikowy |
| D5 | Klucze robocze usuwać | Po zapieczętowaniu. `keymgmt:del` nie jest na klucz — taki token może usunąć dowolny rekord modułu. Token na 60 s, użyty tylko dla KID z tej ceremonii; okno autoryzacji mówi to wprost |
| D6 | Tablica szyfrowana | Jak w protokole |
| D7 | Strona, potem IPFS + CID w Managerze | v0: strona statyczna gotowa pod IPFS; publikacja i Manager poza v0 |
| D8 | Limit 16 | Twardy limit serwera; w interfejsie domyślnie 3 |
| D9 | F1, F4, F5 do Jiry | DEV-536, DEV-537, DEV-538 |
| D11 | Warstwa PQ (02-protokol.md, 4.10) | W v0 od początku: klucz `MLKEM768` z `HPKE` przy wejściu, runda PQ przez `hpke/seal` / `open`, `S` w soli korzenia |
| D12 | Wersje protokołu (02-protokol.md, rozdz. 8) | v0 = KO1 (FW 1.3). Pole `v` w parametrach i kod podzielony tak, żeby KO2 doszło bez przebudowy |

---

## 5. Poza v0

Czynne logowanie telefonem (ścieżka i ekrany są, wyłączone); publikacja w IPFS; ekran w Managerze; workflow GitHub Actions (dojdzie razem
z repozytorium); próba na fizycznych PPA; tryb `ECDH_RAW` w pozostałych SDK (go, rust, php) i w
hem-api-docs — lokalne kopie go nie mają.

Docker nie jest zainstalowany na tej maszynie — serwer sprawdzę zwykłym `node`, obraz zbuduje się
dopiero na serwerze albo w Actions.

---

## 6. Rozstrzygnięte 2026-11-26

| Sprawa | Ustalenie |
|---|---|
| Zgłoszenie F4 | Założone: DEV-537 |
| Logowanie | Teraz hasło; telefon przewidziany w kodzie i w oknie modalnym |
| TLS | Node w kontenerze, TLS robi front (haproxy, nginx…); pierwsze wystawienie na maszynie attest.encedo.com |
| SDK | Poprawić, dopisać, wypchnąć — krok 0 |

## 7. Rozstrzygnięte 2026-11-27

| Sprawa | Ustalenie |
|---|---|
| Pliki strony | 5 plików z `build.sh`: `index.html`, `app.css`, `app.js` (strona), `ceremony.js` (algorytm, bez importów), `hem-sdk.js` (SDK bajt w bajt) |
| Transport | Własny serwer HTTP; relaye onchato (libp2p) odrzucone: brak historii, kolejności i przydziału miejsc, ciężki klient |
| Jeden moduł, jedno miejsce | Serwer odmawia drugiego miejsca temu samemu SKID (`409`); wyjątek: klucz playground przy `KO_TRIAL=on` |
| Odczyt tablicy | Wymaga tokenu miejsca; serwer oddaje wiadomości do wszystkich, te do danego miejsca (`to` jawne tylko przy `pq`) i własne. Bez tokenu tylko rekord 1 (parametry) |
| Stan serwera | Tylko w pamięci, celowo. Restart przerywa ceremonie w toku — uczestnicy zaczynają nową. Trwały magazyn nie jest potrzebny |
