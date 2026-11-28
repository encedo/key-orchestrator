# Key Orchestrator — jeden klucz w N modułach HEM (koncepcja)

Stan 2026-11-26: **v0 zbudowane (protokół KO1, FW 1.3)** i sprawdzone na pięciu instancjach
playground — bez przeglądarki, przez HTTP i przez stronę w Chrome. Czeka na wystawienie i test ręczny.
Plan i jego stan: [04-plan-budowy.md](04-plan-budowy.md).

## Kod v0

| Część | Pliki | Co robi |
|---|---|---|
| Rdzeń protokołu | [core/ko1.mjs](core/ko1.mjs) | Parametry, skróty TH0–TH2, drzewo, sole, odcisk, szyfrowanie tablicy, polityka atestacji. Bez urządzenia i sieci |
| Silnik uczestnika | [core/ceremony.mjs](core/ceremony.mjs) | Cała ceremonia jednego uczestnika; ten sam kod w przeglądarce i w Node |
| Tablica | [core/board-http.mjs](core/board-http.mjs), [core/board-memory.mjs](core/board-memory.mjs) | Klient skrzynki; wersja w pamięci do testów |
| Serwer | [server/server.mjs](server/server.mjs) | Skrzynka kontaktowa + 5 plików strony z `dist/`; Node bez zależności, stan w pamięci, bramka atestacją modułu |
| Budowa strony | [build.sh](build.sh) | Składa stronę w `dist/` (esbuild, bez minifikacji): `index.html`, `app.css`, `app.js` (strona + klient tablicy), `ceremony.js` (algorytm: `core/ko1.mjs` + `core/ceremony.mjs`, bez importów), `hem-sdk.js` (SDK bajt w bajt) |
| Strona | [app/](app/) | Ekrany E1–E9 w stylu Managera (`manager.css` skopiowany 1:1), okno logowania (hasło; telefon w kodzie, wyłączony: `PHONE` w [app/auth.mjs](app/auth.mjs)) |
| SDK | [vendor/hem-sdk/](vendor/hem-sdk/) | `hem-sdk.browser.js` z hem-sdk-js `be0a849` (z trybem `ECDH_RAW`) |
| Testy | [core/ko1.test.mjs](core/ko1.test.mjs) | `node --test core/ko1.test.mjs` — 16 testów rdzenia |
| Próby | [trial/](trial/) | Skrypty na `orch-key1…5` z wynikami (`*.out.txt`), zapisy ceremonii, zrzuty ekranów |
| Wdrożenie | [Dockerfile](Dockerfile), [compose.yaml](compose.yaml), [deploy/](deploy/), [.github/workflows/image.yml](.github/workflows/image.yml) | Obraz, nginx na wzór attest.encedo.com, skrypt wdrożenia, budowa w Actions |
| Dla kryptografa | [KO1-CRYPTO.md](KO1-CRYPTO.md) | Opis ceremonii po angielsku: model, wszystkie wyprowadzenia i sprawdzenia, luki DEV-536/537, pytania |
| Model formalny | [proverif/](proverif/) | ProVerif 2.05, N = 3: `proverif/run.sh` porównuje każdy wynik z oczekiwanym (także kontrole) |
| Nagranie | [trial/video/](trial/video/) | Wideo ceremonii na 5 modułach (`KO_VIDEO=on node trial/08-browser.mjs 5 trial/video`) |

Lokalnie:

```sh
./build.sh                                                             # strona do dist/ (po każdej zmianie w app/, core/, vendor/)
KO_TRIAL=on KO_ORIGIN=http://127.0.0.1:8090 node server/server.mjs      # strona: http://127.0.0.1:8090/
node --test core/ko1.test.mjs                                          # rdzeń
node trial/05-ceremony.mjs 5 AES256                                    # ceremonia bez przeglądarki, 5 instancji
node trial/08-browser.mjs 3                                            # ceremonia przez stronę, headless Chrome (CHROME=… ścieżka)
node verify.mjs ko1-<cid>.json [--privacy|--offline]                   # sprawdzenie zapisu ceremonii bez serwisu (też na stronie: /check); moduły w attest.encedo.com, --privacy lokalnie: łańcuch do root CA + CRL
```

Na serwerze attest.encedo.com: `deploy/deploy.sh` (nginx + kontener na `127.0.0.1:8091`; 8090 na tym hoście zajmuje hem-playground), po DNS i certyfikacie
dla `orchestrator.encedo.com`. Zmienne: `KO_ORIGIN`, `KO_TRIAL` (`on` dopuszcza ceremonie próbne na playground),
`KO_GATE`, `KO_ATTEST`, `KO_MAX_SEATS` — opis na początku [server/server.mjs](server/server.mjs).
Podstawa: `encedo_firmware/docs/HEM_API_reference_1.3.x.md` (FW 1.3.x), `encedo-manager/design/STYLE.md`,
`attest-pki-website`. Adres serwisu: `orchestrator.encedo.com` (w starszych dokumentach roboczo
`keys.encedo.com`); nazwa „Key Orchestrator" i znacznik `KO1` są robocze.

> **Korekta 2026-11-26 — wniosek 2 jest nieprawdziwy dla N ≥ 3 na FW 1.3.x.**
> `keymgmt/derive` przyjmuje `mode: "ECDH_RAW"` dla dowolnego rodzica, a info HKDF nie zależy od trybu.
> Uczestnik może więc wyprowadzić swój klucz roboczy ponownie, z dozwolonym surowym ECDH, i policzyć
> klucz wynikowy poza modułem. Wynika to z kodu firmware i referencji; na module jeszcze niewykonane.
> Szczegóły i propozycja F4: [04-plan-budowy.md](04-plan-budowy.md), pkt 0. Dokumenty 02, 03 i strona
> koncepcji nadal mają starą treść — poprawka po próbie na instancjach.

| Dokument | Co zawiera |
|---|---|
| [01-flow-ui.md](01-flow-ui.md) | Ekrany, teksty, wizualizacja drzewa, stany — w stylu Managera |
| [02-protokol.md](02-protokol.md) | Protokół krok po kroku na dzisiejszym API, porównanie dwóch wariantów, limit N |
| [03-analiza-ryzyka.md](03-analiza-ryzyka.md) | Rejestr ryzyk, ryzyka rezydualne, czego mechanizm nie daje |
| [04-plan-budowy.md](04-plan-budowy.md) | Plan budowy v0: korekta dot. trybu raw w `derive`, składniki, kolejność, pytania |
| [sim/kdh_sim.mjs](sim/kdh_sim.mjs), [sim/output.txt](sim/output.txt) | Produkt uboczny: symulacja samej matematyki obu wariantów (Node, bez HEM) — liczby rund, wyjęcie klucza w pierścieniu, zmowa pary w drzewie. Nie jest częścią koncepcji |

---

## Wnioski

1. **Rotacja surowego sekretu (pkt 6–8 założeń) działa, ale nie daje klucza „tylko w HEM".**
   Wymaga kluczy sesji w trybie `ECDH_RAW`, a wtedy każdy uczestnik jednym wywołaniem
   `crypto/ecdh` wyjmie wspólny sekret i policzy klucz wynikowy poza modułem. Ponieważ klucz sesji
   ma zostać (pkt 9), a wartości pośrednie są jawne, da się to zrobić także po czasie. Referencja
   sama przed tym ostrzega przy `ECDH_RAW`.

2. **To samo da się zrobić bez surowego ECDH, samym `keymgmt/derive`.** `derive` potrafi zapisać
   wynik ECDH jako nowy klucz prywatny X448 w module i oddać jego klucz publiczny. Para modułów
   dostaje więc wspólny klucz, którym robi ECDH z następną parą — drzewo zamiast pierścienia.
   Sekret nie wychodzi z modułu na żadnym kroku. Bez zmian w firmware; `ECDH_RAW` nie jest potrzebny.

3. **Atestacja wystarcza, żeby to sprawdzić zdalnie.** Token atestacji klucza mówi, że klucz powstał
   w module, nie ma trybu raw, moduł nie ma polityki `raw_ecdh_enabled` i działa na wydaniu
   produkcyjnym. Na końcu każdy moduł atestuje klucz wynikowy — N podpisów pod tym samym KID.

4. **Atestacja mówi „prawdziwy moduł", nie „właściwa osoba".** Strona bez kont potrzebuje jednego
   ludzkiego kroku: link przekazany własnym kanałem i sześć słów odcisku porównanych głosem.
   Sekret linku (część po `#`) sprawia, że serwer niczego nie czyta i nie może wejść do składu.

5. **Zostają dwie rzeczy, których protokół nie zamknie.** Zmowa dwóch uczestników z tej samej pary
   drzewa (pozwala im znać klucz poza modułem) oraz sama natura mechanizmu: to N kopii klucza,
   nie udziały — każdy moduł używa go sam.

Limit uczestników: kryptografia go nie wyznacza (N = 16 to 4 rundy i 4 operacje na moduł);
wyznaczają go ludzie, którzy muszą być jednocześnie online, i 12 h życia tokenu.
Propozycja: twardy limit 16, domyślnie 3–8.

---

## Decyzje (podjęte 2026-11-26)

| # | Decyzja | Ustalenie |
|---|---|---|
| D1 | Drzewo na `derive` (B) czy pierścień na `ECDH_RAW` (A) | **Drzewo.** Uwaga: podjęte przed korektą z nagłówka — na FW 1.3.x żaden wariant nie chroni przed uczestnikiem przy N ≥ 3; drzewo da się domknąć zmianą F4, pierścienia nie |
| D2 | Ślad na rodzica: bezpośrednim rodzicem klucza wynikowego bywa klucz roboczy (łańcuch do ⌈log₂ N⌉ wpisów `KEY_DERIVE`) | Przyjęte — firmware nie daje dziś jednego wpisu; pełny łańcuch w zapisie ceremonii i w logu |
| D3 | Dopuszczone moduły | PPA i EPA; playground próbnie. Wybiera inicjator |
| D4 | Potwierdzenie końcowe atestacją klucza wynikowego | Tak — atestować wszystko, co się da |
| D5 | Klucze ceremonii po ceremonii | Usuwać wszystkie poza K: robocze, sesji i PQ (decyzja 2026-11-27). Ślad zostaje w logu modułu i w zapisie ceremonii z atestacjami. `keymgmt:del` nie jest ograniczony do jednego klucza |
| D6 | Tablica | Zaszyfrowana; serwis to tylko skrzynka kontaktowa |
| D7 | Gdzie żyje klient | Strona; potem ewentualnie kopia w IPFS z CID zapisanym na stałe w Managerze |
| D8 | Limit uczestników | 16 (dużo, ale zostaje) |
| D9 | Zgłoszenia do firmware | W epiku DEV-440 „Firmware 1.4.x": [DEV-536](https://encedo.atlassian.net/browse/DEV-536) (F1, atestacja operacji `derive` / `create`) i [DEV-537](https://encedo.atlassian.net/browse/DEV-537) (F4, tryb raw w `derive`) |
| D10 | Atestacja kluczy roboczych po każdej rundzie | Tak — tokeny dostępowe i tak mamy, a koszt dla infrastruktury żaden |
| D11 | Warstwa post-kwantowa | Tak, także z ograniczeniami na 1.3: sekret PQ przez HPKE / ML-KEM-768 w soli korzenia (02-protokol.md, 4.10). Na 1.4 w module: [DEV-538](https://encedo.atlassian.net/browse/DEV-538) (F5) |
| D12 | Wersje protokołu | KO1 = FW 1.3, KO2 = FW 1.4 (F4, F1, F5); minimum firmware sprawdzane w atestacji (02-protokol.md, rozdz. 8) |

Wdrożenie: `orchestrator.encedo.com`; Node w kontenerze, TLS robi serwer przed nim (pierwsze
wystawienie na maszynie attest.encedo.com); obraz docelowo budowany w GitHub Actions, każdy może
postawić własną instancję. Logowanie w v0 hasłem; telefon przewidziany w kodzie.

Instancje do prób (R&D, mogą być jawne): `https://orch-key1.playground.ence.do` … `orch-key5`.

## Ustalenia z 2026-11-26

| # | Pytanie | Odpowiedź | Skutek dla koncepcji |
|---|---|---|---|
| Q1 | Czy produkcyjne PPA mają politykę `raw_ecdh_enabled`? | Tak, a wymusza to atestacja: klucz startowy jest atestowany, klucze pośrednie też powstają w HEM i mogą być atestowane, a klucz pod surowe ECDH może być osobnym kluczem z flagą, również atestowanym | Atestacja pokazuje politykę modułu i tryb klucza, więc ceremonia sama odrzuca to, czego nie dopuszcza. W wariancie B moduł z polityką raw jest odrzucany — **PPA do próby końcowej trzeba spersonalizować bez `raw_ecdh_enabled`** (polityka jest ustawiana raz). Klucze robocze są atestowane po każdej rundzie (D10) |
| Q2 | Czy klucz atestacyjny hem-playground ma certyfikat z produkcyjnego EPA Custody CA? | Tak. Playground to próby koncepcji; próba końcowa na 3–5 fizycznych PPA | Tryb próbny dopuszcza `soft` i wtedy symulator przechodzi jako moduł; ceremonie właściwe tylko `hard` |
| Q3 | Czy tryb `ECDH_RAW` można wykorzystać? | Jest w kodzie, można | Wariant A jest wykonalny i da się go porównać z B na playground. Ograniczenie z wniosku 1 zostaje: atestacja pokaże flagę, ale nie odróżni kroku pośredniego od ostatniego |
| Q4 | Skąd lista dopuszczonych wydań firmware? | Załatwia to atestacja | Bez własnej listy: wystarcza `fw_cid` w atestacji |

Q1 odczytałem tak: „tak, mają, i właśnie atestacją to egzekwujemy". Jeżeli chodziło o coś innego — do poprawy.

## Plan prób

| Etap | Na czym | Dopuszczone | Co sprawdza |
|---|---|---|---|
| 1 | hem-playground, 3–5 instancji | `soft` (tryb próbny, oznaczony w interfejsie) | Flow, komunikaty, oba warianty protokołu obok siebie |
| 2 | 3–5 fizycznych PPA, spersonalizowanych bez `raw_ecdh_enabled` | `hard` | Atestacja z secure elementu, czasy operacji, logowanie telefonem, ślad w logu |

## Licencja

MIT, [LICENSE](LICENSE). SDK w `vendor/hem-sdk/` ma własną licencję MIT ([vendor/hem-sdk/LICENSE](vendor/hem-sdk/LICENSE)).
