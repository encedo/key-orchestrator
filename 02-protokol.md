# Protokół ceremonii klucza wspólnego (propozycja)

Stan: koncepcja, 2026-11-26. Podstawa: `encedo_firmware/docs/HEM_API_reference_1.3.x.md` (FW 1.3.x).
Nazwy robocze: serwis „Key Orchestrator", znacznik protokołu `KO1`.

> **Korekta 2026-11-26.** Stwierdzenia, że w wariancie B pojedynczy uczestnik nie wyjmie klucza
> (rozdz. 4.1, tabela w rozdz. 6), są nieprawdziwe dla N ≥ 3 na FW 1.3.x: `derive` przyjmuje
> `mode: "ECDH_RAW"` dla dowolnego rodzica, a info HKDF nie zależy od trybu, więc klucz roboczy da się
> wyprowadzić ponownie z dozwolonym surowym ECDH. Opis i propozycja F4:
> [04-plan-budowy.md](04-plan-budowy.md), pkt 0. Treść poniżej czeka na poprawkę po próbie na instancjach.

Każde stwierdzenie o zachowaniu modułu pochodzi z referencji API. Tam, gdzie czegoś w niej nie ma,
jest to oznaczone jako **założenie** albo trafia do pytań w [README](README.md).

---

## 1. Cel

N modułów HEM (N ≥ 2, orkiestracja potrzebna od N = 3) ma skończyć z **tym samym kluczem** K
wybranego typu, przy czym:

| # | Właściwość | Znaczenie |
|---|---|---|
| G1 | Tylko HEM | K nigdy nie istnieje poza modułem — ani u serwera, ani w przeglądarce uczestnika |
| G2 | Tylko atestowane klucze | Wkład do K wnoszą wyłącznie klucze wygenerowane w module (`ATT`), co każdy uczestnik sprawdza sam |
| G3 | Wspólny wkład | Nikt nie wybiera K; zależy on od klucza sesji każdego modułu |
| G4 | Zgodność | Albo wszystkie N modułów mają ten sam K, albo ceremonia jest uznana za nieudaną |
| G5 | Ślepy serwer | Serwer pośredniczy, ale nie może podsłuchać, podmienić uczestnika ani wejść do składu |
| G6 | Ślad | K jest kluczem pochodnym bez `ATT`, z udokumentowaną drogą do atestowanego klucza sesji: atestacje w zapisie ceremonii, kroki `KEY_DERIVE` w podpisanym logu modułu. Po ceremonii w module zostaje tylko K |

Poza zakresem: podział klucza (threshold). To jest **replikacja** — każdy moduł ma cały K i może go używać sam.

---

## 2. Fakty z API, na których protokół stoi

| Fakt | Gdzie w referencji | Konsekwencja |
|---|---|---|
| `keymgmt/create` robi klucz z RNG modułu, z flagą `ATT`; `CURVE448` dostaje `ATT,PKEY,ECDH` | Key types, `create` | Klucz sesji = X448 z `create`, bez `mode` |
| `keymgmt/derive`: IKM = ECDH(`kid`, `pubkey`) → HKDF-SHA512(sól `hkdf_salt`, info `encedo-derive:v1:<typ>`) → **nowy klucz zapisany w module**, bez `ATT` | `derive` | Sekret ECDH nie musi wychodzić z modułu, żeby powstał z niego klucz |
| Celem `derive` może być `CURVE448` / `SECP*` z `PKEY,ECDH`, a `return_pubkey` zwraca jego klucz publiczny | `derive`, Key types | **Wynik ECDH może sam stać się kluczem prywatnym do następnego ECDH** — podstawa wariantu B |
| Surowy sekret (`crypto/ecdh` bez `alg`) tylko przy polityce `raw_ecdh_enabled` albo dla klucza `ECDH_RAW`; inaczej 403 | `crypto/ecdh` | Bez tych dwóch rzeczy Z nie opuszcza modułu |
| `hkdf_ctx` zaczynające się od `encedo-` → 400 | `crypto/ecdh`, `kdf` | Host nie odtworzy HKDF z `derive` przez `crypto/ecdh` z `alg` |
| Ostrzeżenie przy `ECDH_RAW`: klucze wyprowadzone przez `derive` „are only as secret as its Z" | `crypto/ecdh` | Istota problemu wariantu A |
| Atestacja z `kid`: `key.type`, `key.modes` (z `ECDH_RAW`, jeśli jest), `properties.privatekey`, `properties.derived`, `pubkey.primary`, `created`, z `include_metadata` także `label` i `descr`; `device.policy`, `device.assurance`, `fw_cid`; `auth.org`, `auth.mth` | `POST system/config/attestation` | Uczestnik może zdalnie sprawdzić: klucz z modułu, bez trybu raw, moduł bez polityki raw, wydanie produkcyjne |
| `nonce` 32..64 B i `aud` trafiają do tokenu bez zmian | tamże | Atestację da się związać z ceremonią i ze stanem transkryptu |
| Atestacja z `kid` wymaga scope dokładnie `keymgmt:use:<kid>` | tamże | KID nie jest znany przed `create` → osobny token po utworzeniu klucza |
| KID = 16 B SHA-1 klucza publicznego; dla symetrycznych — SHA-1 sekretu; ten sam klucz ma ten sam KID w każdym module | Key management, Field rules | Zgodność K sprawdza się porównaniem KID |
| `KEY_DERIVE` w logu = nowy KID ‖ KID rodzica (DEV-519); log podpisany Ed25519 | Audit log | Ślad na rodzica (G6) |
| Token: do 8 scope'ów, `exp` najwyżej 12 h, nieważny po restarcie; `org` = nagłówek `Origin` logowania | Bearer token | Okno ceremonii ≤ 12 h; widać, z jakiej strony się logowano |
| CORS: lista `origin` w konfiguracji, domyślnie `*` | CORS | Strona online może rozmawiać z modułem z przeglądarki |
| attest.encedo.com: `POST /v1/validate` (`jwt`, `crt`) → `valid` + `assurance` (`hard` PPA / `soft` EPA), CORS `*` | attest-pki-website | Weryfikacja łańcucha także dla EPA; domyślnie. Privacy mode (`P.accept.privacy`, ustawia inicjator, domyślnie wyłączony, idzie z zaproszeniem): uczestnicy i bramka serwisu sprawdzają lokalnie łańcuch do przypiętego Root CA (`verifyDevice`) i CRL z pki.encedo.com, bez rejestru wydanych certyfikatów. Walidator zapisu ma ten sam wybór osobno (`/check`, `verify.mjs --privacy`) |

---

## 3. Wariant A — pierścień z surowym ECDH (pomysł wyjściowy)

Opis, żeby było jasne, co porównuję. Każdy moduł tworzy klucz sesji `a_i` w trybie `ECDH_RAW`.
Dla każdego uczestnika `i` pozostali po kolei mnożą punkt przez swój skalar (`crypto/ecdh` bez `alg`,
wynik X448 to współrzędna u, więc od razu nadaje się jako `pubkey` dla następnego), aż powstanie
`Q_i = (∏_{j≠i} a_j)·G`. Na końcu każdy robi `keymgmt/derive(kid = a_i, pubkey = Q_i)` i wszyscy mają
`Z = (∏ a_j)·G` jako IKM tego samego K.

Co się zgadza: działa na dzisiejszym API, bezpośrednim rodzicem K jest klucz sesji (dokładnie pkt 9
wymagań), a wartości pośrednie `Q` są jawne z założenia — z samych `Q` Z nie wynika.

Co się nie zgadza:

1. **Każdy uczestnik może wyjąć K z modułu.** Klucz sesji ma tryb `ECDH_RAW`, więc ten sam uczestnik,
   tym samym tokenem, wywoła `crypto/ecdh` bez `alg` na `(a_i, Q_i)` i dostanie surowe Z. Sól i info
   HKDF są jawne, więc K policzy programowo. Moduł nie odróżnia „kroku pośredniego" od „kroku
   ostatniego". Atestacja tego nie wyklucza — przeciwnie, pokaże `modes: ["ECDH","ECDH_RAW"]`.
2. **To jest trwałe.** Klucz sesji ma zostać w module (pkt 9), a `Q_i` przeszło przez serwer i
   przeglądarki. Każdy, kto kiedykolwiek dostanie token `keymgmt:use:<kid sesji>` na jednym z N
   modułów, odtworzy K — także za rok. Tajność K na zawsze zależy od najsłabszego z N hostów.
3. **Wartości pośrednich nie da się atestować.** Punkt, który uczestnik podaje dalej, jest liczbą z
   przeglądarki; nikt nie sprawdzi, że wyszła z modułu.
4. **Skala.** N−1 rund po kolei i N·(N−2) operacji raw (N = 8: 7 rund, 48 operacji; N = 16: 15 rund,
   224 operacje). Jeden nieobecny blokuje łańcuch.

Wniosek: wariant A spełnia G1 tylko wobec osób z zewnątrz i serwera. Wobec uczestników — nie.
Skoro mechanizm ma zastąpić import klucza i dać klucz „tylko w HEM", to za mało.

---

## 4. Wariant B — drzewo kluczy pochodnych (rekomendowany)

### 4.1 Idea

Zamiast podawać dalej surowy wynik ECDH, każdy krok zamyka go w module jako **nowy klucz prywatny**.
`keymgmt/derive` z celem `CURVE448` robi dokładnie to: dwie strony, które policzyły to samo Z,
dostają ten sam klucz prywatny X448 i ten sam klucz publiczny. Tym kluczem — już wspólnym dla
pary — robi się następne ECDH z kolejną parą. Po ⌈log₂ N⌉ poziomach wszyscy mają ten sam korzeń.

```
                    K  (klucz wynikowy, typ z parametrów)            runda 3
                 ┌──┴───────────────────────┐
             w1234                          │                        runda 2
          ┌────┴─────┐                      │
        w12         w34                     │                        runda 1
       ┌─┴─┐       ┌─┴─┐                    │
      M1   M2     M3   M4                   M5                       klucze sesji (ATT)
```

- `M1..M5` — klucze sesji, każdy w swoim module, z `create`.
- `w12` — klucz roboczy: `M1` robi `derive(kid = M1, pubkey = pub(M2))`, `M2` robi
  `derive(kid = M2, pubkey = pub(M1))`. Oba moduły mają teraz ten sam klucz prywatny `w12`.
- `w1234` — moduły 1 i 2 robią `derive(kid = w12, pubkey = pub(w34))`, moduły 3 i 4 symetrycznie.
- `K` — moduły 1..4: `derive(kid = w1234, pubkey = pub(M5), type = <typ wynikowy>)`; moduł 5:
  `derive(kid = M5, pubkey = pub(w1234), type = <typ wynikowy>)`.

Nigdzie nie ma `crypto/ecdh`. Klucze sesji mają zwykły tryb `ECDH`, a moduł nie może mieć polityki
`raw_ecdh_enabled` — jedno i drugie widać w atestacji.

To znana konstrukcja (drzewiaste uzgadnianie klucza grupowego: TGDH, drzewa w MLS/ART). Nowe jest
tylko to, że węzłem drzewa jest klucz zamknięty w module, a nie liczba w pamięci programu.

### 4.2 Role

| Kto | Co robi | Czemu ufa |
|---|---|---|
| Moduł HEM | generuje, wyprowadza, atestuje | — (kotwica zaufania) |
| Klient (strona w przeglądarce uczestnika) | rozmawia z własnym modułem i z tablicą, sprawdza cudze atestacje, liczy skróty | własnemu modułowi; cudzym — tylko po atestacji |
| Tablica (serwer serwisu) | przechowuje i rozsyła wiadomości ceremonii; wpuszcza tylko posiadaczy modułu | niczemu; sam nie jest zaufany |
| attest.encedo.com / pki.encedo.com | łańcuch certyfikatów, odwołania, poziom `hard`/`soft` | kotwica PKI Encedo |
| Kanał poza serwisem | przekazanie linku; porównanie odcisku głosem | jedyne miejsce, gdzie „moduł" łączy się z „osobą" |

### 4.3 Sekret linku: serwer niczego nie czyta

Link ma postać `https://<serwis>/c/<cid>#<t>`.

- `cid` — identyfikator ceremonii, 16 losowych bajtów.
- `t` — 32 losowe bajty we **fragmencie** adresu; przeglądarka nie wysyła fragmentu do serwera.
- Każda wiadomość na tablicy jest zaszyfrowana i uwierzytelniona (AEAD) kluczem
  `HKDF-SHA256(t, sól = cid, info = "KO1 board")`; dane dołączone: `cid`, numer wiadomości, miejsce, typ.

Skutek: serwer widzi szyfrogramy, numery miejsc i czasy. Nie zna kluczy publicznych, typu ani
etykiety K i nie potrafi wstawić własnej wiadomości. Może tylko gubić, opóźniać albo powtarzać.

Żeby serwis nie był otwartą skrzynką dla każdego, serwer ma jedną bramkę: otwarcie ceremonii i
zajęcie miejsca wymagają **atestacji modułu** (bez `kid`) na `nonce` wydany przez serwer, sprawdzonej
w attest.encedo.com. To jest cała „autoryzacja" — żadnych kont. Serwer dowiaduje się, który moduł
(SKID klucza atestacyjnego) i kiedy; niczego więcej.

### 4.4 Parametry i skróty transkryptu

Parametry ceremonii `P` (zapis kanoniczny, ustalany raz przez inicjatora):

| Pole | Treść |
|---|---|
| `cid`, `n` | identyfikator, liczba miejsc |
| `session` | typ klucza sesji: `CURVE448` (domyślnie) albo `SECP521R1` |
| `result` | typ klucza wynikowego, `mode` (gdzie dotyczy), `label` (1..64 ASCII), `descr` (≤ 128 B) |
| `v` | wersja protokołu: `KO1` (FW 1.3) albo `KO2` (FW 1.4), rozdz. 8 |
| `accept` | dopuszczone poziomy (`hard` / `hard`+`soft`), minimalne firmware (`fw_min`, wynika z `v`), opcjonalnie zamknięta lista modułów (SKID) |
| `origin`, `opened`, `expires` | adres serwisu, czas otwarcia, czas wygaśnięcia (≤ 12 h) |

Skróty (SHA-256, każdy z własnym prefiksem):

| Skrót | Z czego | Do czego |
|---|---|---|
| `TH0` | `P` | `nonce` atestacji klucza sesji |
| `TH1` | `TH0` + N wpisów miejsc (klucz publiczny sesji, SKID modułu, skrót atestacji) | odcisk do porównania głosem; sole węzłów |
| `TH2` | `TH1` + klucze publiczne wszystkich węzłów roboczych | sól korzenia; `nonce` atestacji K |

Każda sól `derive` zawiera skrót transkryptu. Jeżeli dwóch uczestników widzi inny skład albo inny
węzeł, dostaną **inne klucze** — niezgodność nie zależy od tego, czy ktoś ją zauważy, tylko wychodzi
w kluczu. To realizuje G4 kryptograficznie, a nie przez porównywanie komunikatów.

### 4.5 Przebieg

**Faza 0 — otwarcie (inicjator).**
1. Klient losuje `cid` i `t`, składa `P`, liczy `TH0`.
2. Token T1 (`keymgmt:gen`) → `keymgmt/create`: `type` wg `P.session`, `label` `KO session <cid>`,
   `descr` = znacznik `KO1:S:` + `cid`, `return_pubkey`.
3. Token T2 (`keymgmt:gen` + `keymgmt:use:<kid sesji>`), ważny do końca ceremonii.
4. Atestacja klucza sesji: `kid`, `include_metadata: true`, `aud = "ko1:<cid>"`,
   `nonce = SHA-256("KO1/join" ‖ TH0 ‖ klucz publiczny sesji)`; do tego `crt` z `GET system/config/attestation`.
5. Bramka serwera, potem na tablicę: `P` i wpis miejsca 1. Inicjator rozsyła link.

**Faza 1 — dołączenie (każdy z pozostałych).**
1. Klient odszyfrowuje `P`, pokazuje, **co ma powstać** (typ, etykieta, opis, liczba modułów, kto otworzył).
2. Sprawdza atestację inicjatora według polityki z 4.6.
3. Kroki 2–4 fazy 0 na własnym module; wpis miejsca na tablicę.

**Faza 2 — zamknięcie składu.**
1. Gdy jest N wpisów, każdy klient sam sprawdza N−1 cudzych atestacji (polityka 4.6) i liczy `TH1`.
2. Klient pokazuje **odcisk ceremonii**: 6 słów z `SHA-256("KO1/fp" ‖ TH1)` oraz drzewo — kto jest z kim w parze.
3. Uczestnicy porównują słowa poza serwisem (rozmowa). Każdy potwierdza; klient wysyła zgodę.
4. Rundy ruszają dopiero po N zgodach.

**Faza 3 — rundy (automatycznie).**
Drzewo: lewostronnie zrównoważone nad miejscami 1..N. Węzły tej samej wysokości liczą się równolegle.
Dla węzła `v` z dziećmi `L`, `R`:

- `sól_v = SHA-256("KO1/node" ‖ TH1 ‖ id(v) ‖ pub(L) ‖ pub(R))`;
- każdy członek `L`: `derive(kid = jego klucz węzła L, pubkey = pub(R), type = P.session, hkdf_salt = sól_v, return_pubkey)`;
  każdy członek `R` — symetrycznie z `pub(L)`;
- etykieta `KO node <cid> <id>`, `descr` = `KO1:N:` + `cid` + `id`;
- każdy ogłasza `pub(v)` **atestacją klucza roboczego** (ustalenie z 2026-11-26): `kid` = klucz węzła,
  `nonce = SHA-256("KO1/node" ‖ TH1 ‖ id(v) ‖ pub(v))`. Klient przyjmuje `pub(v)` tylko z atestacji
  podpisanych kluczami modułów ze składu, z `properties.privatekey = true`, `properties.derived = true`
  i `modes = ["ECDH"]`. `pub` liścia bierze się z atestowanego wpisu miejsca;
- klient idzie dalej tylko wtedy, gdy wszystkie atestacje `pub(v)` z poddrzewa `v` mówią to samo.

Co daje atestacja węzłów: podszycie się i rozdzielenie grupy wychodzą w rundzie, w której powstały,
z dowodem, który moduł co podpisał; zapis ceremonii ma pełny łańcuch atestowanych kluczy
(klucz sesji → klucze robocze → K). Czego nie daje: atestacja mówi, że klucz jest w module i jest
pochodny, ale nie mówi, **z czego** go wyprowadzono — zmowa pary (03-analiza-ryzyka.md, R2) zostaje do czasu F1.

Koszt: atestacja z `kid` wymaga scope `keymgmt:use:<kid>`, a KID węzła jest znany dopiero po `derive`,
więc po każdej rundzie potrzebny jest nowy token.

**Faza 4 — klucz wynikowy.**
`sól_K = SHA-256("KO1/root" ‖ TH2)`. Ostatni `derive` ma `type`, `mode`, `label` i `descr` z `P`.
Wynik: KID K — jednakowy we wszystkich modułach.

**Faza 5 — potwierdzenie atestacją (obowiązkowe).**
Token T3 (`keymgmt:use:<KID K>`). Każdy moduł atestuje K: `kid = KID K`, `include_metadata: true`,
`aud = "ko1:<cid>"`, `nonce = SHA-256("KO1/confirm" ‖ TH2 ‖ KID K)`.

Klient uznaje ceremonię za udaną dopiero, gdy ma **N atestacji K**, z których każda:
- jest podpisana tym samym kluczem atestacyjnym (SKID), który podpisał wpis danego miejsca;
- ma właściwy `nonce` i `aud`;
- ma `key.kid` równe własnemu KID K, `type` / `modes` / `label` / `descr` zgodne z `P`,
  `properties.derived = true`; dla klucza asymetrycznego ten sam `pubkey.primary`.

Dlaczego atestacją, a nie zwykłym „mam ten sam KID": komunikat na tablicy może podrobić każdy, kto zna
`t`, czyli każdy uczestnik. Atestacji cudzego modułu nie podrobi nikt. Bez tego nieuczciwy uczestnik
w zmowie z serwerem mógłby rozdzielić grupę i wmówić części uczestników, że reszta potwierdziła.

**Faza 6 — zapis ceremonii.**
Plik: `P`, wpisy miejsc z atestacjami, klucze publiczne węzłów, N atestacji K, skróty. Każdy uczestnik
go pobiera; da się go sprawdzić bez serwisu (podpisy modułów + PKI Encedo). Serwer kasuje ceremonię po wygaśnięciu.

### 4.6 Kiedy klucz sesji jest dopuszczony

Wszystkie punkty muszą być spełnione; sprawdza je klient każdego uczestnika, nie serwer.

| # | Sprawdzenie | Po co |
|---|---|---|
| 1 | Podpis ES256 kluczem `jwk`; `kid` nagłówka = SHA-1(`jwk`); `aud`, `nonce` zgodne | token jest dla tej ceremonii i tego klucza |
| 2 | `crt` → łańcuch do przypiętego Encedo Root, nieodwołany; poziom `hard`/`soft` **z weryfikacji ścieżki**, nie z tokenu; poziom dopuszczony w `P` | prawdziwy moduł |
| 3 | `device.fw_cid` obecny; firmware ≥ minimalnego. Bez własnej listy wydań — wg ustalenia załatwia to atestacja | build R&D nie ma `fw_cid`, a ma `/api/diag/memdump` |
| 4 | `device.policy` **nie** zawiera `raw_ecdh_enabled` | inaczej surowe Z wychodzi dla każdego klucza ECDH |
| 5 | `key.type` = typ sesji; `key.modes` = dokładnie `["ECDH"]` | bez `ECDH_RAW` |
| 6 | `properties.privatekey = true`, `properties.derived = false` | klucz z RNG modułu (`ATT`), nie pochodny, nie import |
| 7 | `key.pubkey.primary` = klucz z wpisu miejsca; `key.descr` = znacznik tej ceremonii | atest dotyczy tego klucza |
| 8 | SKID modułu nie powtarza się w składzie; przy zamkniętej liście — jest na niej | jeden moduł = jedno miejsce |
| 9 | `auth.org` = adres serwisu (ostrzeżenie, gdy inny) | logowanie ze strony-podróbki |
| 10 | Czas: weryfikacja na żywo w oknie `exp` (300 s); przy późniejszej — wiąże `nonce` | świeżość |

### 4.7 Tokeny

| Token | Scope | Do czego |
|---|---|---|
| T1 | `keymgmt:gen` | `create` klucza sesji (krótki) |
| T2 | `keymgmt:gen`, `keymgmt:use:<kid sesji>` | atestacja klucza sesji, `derive` w rundzie 1 |
| T3… | `keymgmt:gen`, `keymgmt:use:<kid klucza z tej rundy>` | po każdej rundzie: atestacja nowego klucza roboczego, `derive` w następnej |
| ostatni | `keymgmt:use:<KID K>` | atestacja klucza wynikowego |

Razem 2 + ⌈log₂ N⌉ logowań na uczestnika (N = 5: pięć). Strona **nie prosi** o `keymgmt:list`,
`keymgmt:del`, `keymgmt:upd` ani `system:*`: nie widzi i nie ruszy innych kluczy. Przy logowaniu
hasłem wszystkie tokeny da się wydać z jednego wpisania hasła (klient trzyma klucz użytkownika w
pamięci na czas ceremonii); przy telefonie każdy token to osobne zatwierdzenie. Token żyje tylko w
pamięci karty przeglądarki. F3 sprowadziłoby to do jednego logowania.

### 4.8 Co zostaje w module

| Klucz | Flagi | Los po ceremonii |
|---|---|---|
| Klucz sesji | `ATT,PKEY,ECDH` | usuwany |
| Klucz PQ | `ATT,PKEY,HPKE,MLKEM` | usuwany |
| Klucze robocze węzłów, najwyżej ⌈log₂ N⌉ − 1 | `PKEY,ECDH`, bez `ATT` | usuwane |
| Klucz wynikowy K | wg `P`, bez `ATT` | zostaje: cel ceremonii |

Sprzątanie to jeden token `keymgmt:del` po zapieczętowaniu K (decyzja 2026-11-27, zmienia pkt 9
wymagań: klucz sesji nie zostaje). Powody:

- Ślad nie potrzebuje kluczy. Atestacje klucza sesji, PQ i węzłów są w zapisie ceremonii, a
  `KEY_DERIVE` (nowy KID ‖ KID rodzica) dla każdego kroku zostaje w podpisanym logu modułu, więc droga
  `K ← węzeł ← … ← klucz sesji` da się sprawdzić także po usunięciu.
- Klucz sesji w module pozwala uczestnikowi w dowolnym momencie później wyprowadzić łańcuch jeszcze raz
  w trybie `ECDH_RAW` i policzyć K poza modułem (9.1 w KO1-CRYPTO.md, DEV-537). Usunięcie zamyka to okno
  po ceremonii; w jej trakcie luka zostaje do KO2.
- Klucz PQ w module pozwala później otworzyć udziały `S_i`, jeśli ktoś nagrał wiadomości z tablicy.

Gdy sprzątanie się nie uda albo uczestnik odmówi, K i tak jest zapieczętowany; strona pokazuje, co
zostało, z przyciskiem do usunięcia.

**Odstępstwo od pkt 9 wymagań:** bezpośrednim rodzicem K jest klucz sesji tylko u tego uczestnika,
którego liść jest dzieckiem korzenia (na rysunku: M5). U pozostałych łańcuch ma do ⌈log₂ N⌉ ogniw.
Pełny łańcuch KID jest w zapisie ceremonii. Jeżeli ślad ma być jednym wpisem — patrz propozycja F1.

Miejsce w magazynie kluczy: rekord X448 z etykietą 24 B i opisem 64 B to 256 B.

### 4.9 Przerwanie

Ceremonia nie ma stanu „częściowo udana". Brak którejkolwiek z N atestacji K, niezgodne ogłoszenia
węzła, odmowa modułu (np. 409 — magazyn pełny) albo upływ czasu = ceremonia zatrzymana, K nieprzyjęty.
Moduły, które zdążyły wyprowadzić klucz, mają go usunąć; klient mówi wprost, co zostało w module
(po etykietach `KO …`). Powtórka wymaga nowych kluczy sesji i nowego `cid`.

### 4.10 Warstwa post-kwantowa (D11)

Drzewo X448 jest klasyczne. Kto nagra ceremonię (klucze publiczne są w atestacjach i w zapisie),
z komputerem kwantowym odtworzy klucze węzłów i sekret korzenia. Warstwa PQ dokłada do klucza
wynikowego drugi sekret `S`, przekazany tylko przez ML-KEM.

Wszystko na API 1.3, bez zmian w firmware:

1. **Wejście (faza 0 i 1).** Obok klucza sesji każdy tworzy klucz `MLKEM768` z `mode: "HPKE"`
   (`create`, z `ATT`) i atestuje go tak jak klucz sesji. Wpis miejsca zawiera jego klucz publiczny.
   Sprawdzenie: `type = MLKEM768`, `modes` z `HPKE`, `derived = false`, `privatekey = true`.
2. **Runda PQ (po fazie 2, równolegle z rundami drzewa).** Każdy uczestnik `i`:
   - losuje `S_i` (32 B, `crypto/random` modułu);
   - dla każdego `j ≠ i`: `hpke/seal` z `pubkey = pk_ML-KEM(j)`, `kem = MLKEM768`,
     `info = "KO1/pq" ‖ cid`, `aad = TH1 ‖ i ‖ j`, `msg = S_i`. Do tego wystarczy dowolny ważny token;
   - odbiorca `j`: `hpke/open` swoim kluczem ML-KEM (`keymgmt:use:<kid ML-KEM>`), dostaje `S_i`.
3. **Sekret wspólny:** `S = SHA-256("KO1/pq" ‖ TH1 ‖ S_1 ‖ … ‖ S_N)`.
4. **Korzeń:** `sól_K = SHA-256("KO1/root" ‖ TH2 ‖ S)`.

Klucz wynikowy zależy od sekretu korzenia drzewa (zostaje w module) i od `S` (przeszedł tylko przez ML-KEM).
Nagranie ceremonii nie wystarcza, żeby go odtworzyć później.

Koszt: N−1 `seal` i N−1 `open` na uczestnika, jedna runda, bez dodatkowego czasu (równolegle z
drzewem). Klucz wynikowy powstaje dopiero z `S`, więc nie ma chwili, w której istnieje wersja tylko klasyczna.

Ograniczenia na 1.3:

| Ograniczenie | Skutek |
|---|---|
| `hpke/open` oddaje `S_i` do przeglądarki | Uczestnicy znają `S`. Ochrona PQ działa wobec osób z zewnątrz, nie wobec uczestników |
| Sekret z hosta wchodzi do `derive` tylko solą | Opiera się na HKDF-Extract z solą jako kluczem — słabiej niż oba sekrety w IKM |
| Atestacje są podpisane ES256 | Podrobienie kwantowe działa tylko w trakcie ceremonii; nagranie i odszyfrowanie później tego nie dotyczy |

Na 1.4 (F5, DEV-538): `derive` z drugim wejściem ML-KEM w module — `S` nie wychodzi do hosta.

---

## 5. Limit uczestników

| N | Rundy (B) | `derive` na moduł, najwyżej (B) | Rundy (A) | Operacje raw łącznie (A) |
|---|---|---|---|---|
| 2 | 1 | 1 | 1 | 0 |
| 3 | 2 | 2 | 2 | 3 |
| 4 | 2 | 2 | 3 | 8 |
| 5 | 3 | 3 | 4 | 15 |
| 8 | 3 | 3 | 7 | 48 |
| 16 | 4 | 4 | 15 | 224 |

W wariancie B koszt kryptograficzny nie ogranicza N. Ograniczają go ludzie i czas:

- wszyscy muszą być jednocześnie przy otwartej stronie w fazach 2–5 (same rundy to sekundy);
- token żyje najwyżej 12 h, więc od pierwszego do ostatniego dołączenia nie może minąć więcej;
- każdy dodatkowy uczestnik to kolejna osoba, która musi porównać odcisk, i kolejny punkt, w którym
  ceremonia może się zatrzymać.

Propozycja: twardy limit **16** (4 rundy), w interfejsie domyślnie 3–8.

---

## 6. Porównanie

| | A: pierścień, `ECDH_RAW` | B: drzewo, `derive` |
|---|---|---|
| Wymaga zmian w firmware | nie | nie |
| K poza modułem — osoba z zewnątrz, serwer | nie | nie |
| K poza modułem — jeden nieuczciwy uczestnik | **tak** | nie |
| K poza modułem — zmowa | każdy sam | wszyscy z jednego poddrzewa (najmniej: para) |
| K odtwarzalny później z klucza sesji + transkryptu | **tak, bezterminowo** | nie |
| Co atestacja mówi o kluczu sesji | „z modułu, ale z trybem raw" | „z modułu, sekret nie wychodzi" |
| Rundy | N − 1, po kolei | ⌈log₂ N⌉, równolegle w poziomie |
| Bezpośredni rodzic K | klucz sesji | klucz sesji albo klucz roboczy |
| Moduły z polityką `raw_ecdh_enabled` | dopuszczalne | **wykluczone** |

Rekomendacja: **B**. Tryb `ECDH_RAW` nie jest w nim potrzebny.

---

## 7. Propozycje dla firmware (nie są warunkiem startu)

| # | Propozycja | Co daje |
|---|---|---|
| F1 | Pochodzenie w atestacji klucza pochodnego: zapisane przy `derive` KID rodzica, skrót klucza publicznego partnera i skrót soli, zwracane w bloku `key` | Zamyka ryzyko zmowy pary (każdy węzeł da się prześledzić do atestowanych liści); ślad na rodzica w samym kluczu, nie tylko w logu |
| F2 | Tryb klucza „tylko `derive`": klucz ECDH, który nie przyjmuje `crypto/ecdh` ani HMAC/szyfrowania z partnerem | Mniejsza powierzchnia: dziś klucz sesji nadal daje wyrocznię na skrót Z |
| F3 | Atestacja klucza w ramach tokenu, którym go utworzono lub wyprowadzono (np. `create` / `derive` z blokiem atestacji) | Jedno logowanie na całą ceremonię zamiast 2 + ⌈log₂ N⌉ |
| F4 | Tryb raw w info HKDF `derive` (DEV-537) | Klucz raw to inny klucz niż nie-raw |
| F5 | `derive` z drugim wejściem ML-KEM (DEV-538) | Sekret PQ zostaje w module |

Zgłoszenia: F1 + F3 = DEV-536, F4 = DEV-537, F5 = DEV-538 (epik DEV-440).

---

## 8. Wersje protokołu

Każda wersja wymaga minimalnego firmware. Wersję i minimum zapisuje inicjator w `P` (`v`, `accept.fw_min`);
klient odrzuca moduł, którego atestacja pokazuje starsze firmware.

| Wersja | Firmware | Co daje | Czego nie daje |
|---|---|---|---|
| **KO1** | 1.3.x | Drzewo X448 na `derive`, atestacja wszystkich kluczy, warstwa PQ przez sól (4.10) | Ochrony przed uczestnikiem przy N ≥ 3 (raw w `derive`), przed zmową pary; PQ wobec uczestników |
| **KO2** | 1.4 z F4, F1, F5 | Jak KO1, plus: klucz raw ≠ nie-raw, atestacja operacji (rodzic, partner, sól), sekret PQ w IKM w module, jedno logowanie | — |

Wersje nie mieszają się w jednej ceremonii. KO1 zostaje dostępne, dopóki inicjator je wybiera; serwis może je
wyłączyć, gdy KO2 będzie dostępne na wszystkich wspieranych wydaniach.
