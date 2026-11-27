# Flow i interfejs (propozycja)

Stan: koncepcja, 2026-11-26. Styl według `encedo-manager/design/STYLE.md`; komponenty z
`encedo-manager/app/style.css`. Teksty interfejsu są po angielsku, tak jak w Managerze
(pisownia brytyjska, moduł to „the module"). Protokół pod spodem: [02-protokol.md](02-protokol.md), wariant B.

---

## 1. Zasady przeniesione z Managera

| Zasada ze STYLE.md | Jak działa tutaj |
|---|---|
| Zielony = w module, rdzawy = oddane hostowi | Zielone: atestowany klucz sesji, zgodny odcisk, klucz wynikowy w module. Rdzawe: link-zaproszenie (sekret żyjący na hoście), moduł odrzucony, niezgodność, ceremonia zatrzymana. Nic poza tym nie dostaje koloru |
| Nagłówek to zdanie o stanie | „Four of five modules are seated.", „Round 2 of 3 is running.", „The same key is now sealed in five modules." — nagłówek zmienia się razem ze stanem |
| Mono = wartość dosłowna | Numer seryjny modułu, KID (zawsze całe 32 znaki), scope, typ klucza, słowa odcisku, link |
| Pole bajtowe nie jest dekodowane | Opis klucza (`descr`) pokazany jako base64 z licznikiem bajtów; tekst wolno w nie *wpisać*, nie *odczytać* |
| Nazwij koszt | Każdy ekran, który coś zostawia w module albo coś wynosi, mówi co i na jak długo |
| Powiedz, czego nie zrobiono | Zatrzymana ceremonia mówi, w której rundzie, przez które miejsce i co zostało w module |
| Kontrolki mówią, co się stanie | „Make the session key", „The words match", „Stop the ceremony" — nie „Next", nie „OK" |

Układ: pierwsze ekrany (start, moduł, zaproszenie) to jedna karta na środku, jak logowanie w Managerze.
Od otwarcia ceremonii — dwie kolumny: po lewej wąska szyna z etapami (zamiast nawigacji Managera;
to proces liniowy, nie zbiór sekcji), po prawej stan. Stopka szyny jak w Managerze: adres modułu,
kto zalogowany, „Sign out".

---

## 2. Mapa ekranów

```
                 ┌─────────── inicjator ───────────┐
 E1 Start ──► E2 Moduł ──► E3 Nowa ceremonia ──► E4 Miejsca ──┐
    │                                                         ├──► E6 Odcisk ──► E7 Rundy ──► E8 Zapieczętowano
    └─(link)─► E5 Zaproszenie ──► E2 Moduł ──► E4 Miejsca ────┘        │            │
                 └────────── uczestnik ──────────┘                     └────────────┴──► E9 Zatrzymano
```

Etapy na szynie: `Module · Ceremony · Seats · Fingerprint · Rounds · Record`.
Uczestnik widzi te same ekrany od E4; nie ma E3, ma E5.

---

## 3. Ekrany

### E1 — Start

| | |
|---|---|
| Eyebrow | `KEY CEREMONY` |
| Nagłówek | „One key, made together, sealed in every module." |
| Treść | Trzy kroki (`.steps`): **Connect your module** — it makes a session key and proves the key was made inside it. **Seat the others** — one link; only attested modules can take a seat. **Compare six words, then run the rounds** — each module derives the same key and attests it. |
| Akcje | `Open a ceremony` (zielony) · `I have a link` (neutralny) |
| Koszt (`.item`) | *Everyone at once* — all modules have to be reachable while the rounds run. *Every module holds the whole key* — this makes copies, not shares; any one module can use the key alone. *The server* — it passes sealed messages and cannot read them; it can stop a ceremony, it cannot join one. |

### E2 — Moduł

Karta jak „Sign in" Managera: w nagłówku karty adres modułu i firmware, pole hasła, `Unlock` /
`Ask my phone instead`. Pod polem jedna linia mono z tym, o co strona prosi:

> `keymgmt:gen` · `keymgmt:use:<session key>` — this page cannot list, change or delete your other keys.

Po zalogowaniu i sprawdzeniu atestacji modułu — werdykt jako nagłówek i siatka stanu:

```
┌ my.ence.do ─────────────────────────── firmware 1.3.x · PPA ┐
│ THE MODULE ANSWERED                                          │
│ The module is genuine and keeps its secrets.                 │
├───────────────────┬───────────────────┬──────────────────────┤
│ GENUINE           │ ASSURANCE         │ FIRMWARE             │
│ yes               │ hard              │ production release   │
├───────────────────┼───────────────────┼──────────────────────┤
│ RAW ECDH          │ SIGNED IN         │ CLOCK                │
│ off               │ password · 2 s ago│ trusted              │
└───────────────────┴───────────────────┴──────────────────────┘
```

Warianty nagłówka (rdzawe wartości w siatce, jedna rdzawa pigułka):

- „This module hands out raw shared secrets. It cannot take a seat." — polityka `raw_ecdh_enabled`.
  Pod spodem: polityki nie da się zmienić bez ponownej personalizacji.
- „This module runs a development build. It cannot take a seat." — brak `fw_cid`.
- „The module could not be checked. attest.encedo.com did not answer." — stan, nie błąd; `Try again`.
- „This module is an EPA. The ceremony takes PPA modules only." — gdy `P.accept` = `hard`.

Pod spodem: `GET auth/token` → logowanie → `GET` i `POST system/config/attestation` (bez `kid`) →
weryfikacja łańcucha.

### E3 — Nowa ceremonia (inicjator)

| | |
|---|---|
| Eyebrow | `NEW CEREMONY` |
| Nagłówek | „Nothing is made until every module has answered." |
| Formularz | **Modules** — liczba 2..16 (domyślnie 3). **Resulting key** — typ (`AES256`, `SHA2-256`, `SECP256R1`, `ED25519`, …) i, gdzie dotyczy, użycie (`ECDH` / `ExDSA`). **Label** — 1..64 znaków ASCII. **Description** — do 128 B, pokazane jako base64, licznik `0 / 128`. **Session key** — `CURVE448` (domyślnie) / `SECP521R1`. **Accept** — `PPA only` (domyślnie) / `PPA and EPA`. **Open for** — 1 h … 12 h |
| Akcja | `Make the session key and open the ceremony` |
| Koszt | *What stays in your module* — a session key (kept), up to ⌈log₂ N⌉ − 1 working keys (removable), the new key. *What the others will see* — your module's serial, firmware and how you signed in. |

Ostrzeżenia zależne od wyboru, w miejscu wyboru: typ HMAC — „A module can hand out bytes derived
from this key."; tryb `ECDH_RAW` klucza wynikowego — rdzawa linia „Every module will be able to take
this key's shared secrets out."

Pod spodem: faza 0 protokołu (`create`, drugi token, atestacja klucza sesji, bramka serwera).

### E4 — Miejsca

```
SEATS
Two of five modules are seated.

┌ INVITATION ─────────────────────────────────── open for 11 h 42 min ┐
│ https://keys.encedo.com/c/9f2c41d07a6be35c…#Qm3x…                    │
│ [ Copy the link ]   The part after # never reaches the server.       │
│ Whoever holds this link and a genuine module can take a seat.        │
└──────────────────────────────────────────────────────────────────────┘

 SEAT  MODULE                  SAYS      TIER   SIGNED IN        STATE
 1     #0123608db27b9997ee     Ann       hard   password         ● ATTESTED  (you)
 2     #01236a11c09d4470ee     Bartek    hard   phone · bio      ● ATTESTED
 3     —                       —         —      —                ○ WAITING
 4     —                       —         —      —                ○ WAITING
 5     —                       —         —      —                ○ WAITING

 REFUSED  #0123aa07e5d21c33ee — hands out raw shared secrets
```

- Karta zaproszenia ma rdzawy akcent i przycisk w wariancie `.exposed`: link jest sekretem, który
  żyje na hoście. Obok kod QR (zawsze ciemny na białym).
- Kolumna **Says** to nazwa podana przez uczestnika; nagłówek kolumny mówi wprost, że to deklaracja.
  Tożsamością jest numer modułu z certyfikatu.
- Wiersz otwiera się pod sobą (`tr.detail`): pełny wynik sprawdzenia atestacji punkt po punkcie
  (lista z 02-protokol.md, 4.6), KID klucza sesji, `blob` z atestacją i przycisk kopiowania.
- Odrzucony moduł jest wymieniony z powodem — nie znika po cichu.
- Uczestnik widzi tę samą tabelę bez karty zaproszenia.

Nagłówek po zapełnieniu: „Every seat is taken." i przejście do E6.

### E5 — Zaproszenie (uczestnik po otwarciu linku)

| | |
|---|---|
| Eyebrow | `INVITATION` |
| Nagłówek | „You are asked to make a key with four other modules." |
| Siatka stanu | `RESULTING KEY` AES256 · `LABEL` Backup KEK · `DESCRIPTION` (base64) · `MODULES` 5 · `OPENED BY` #0123608db27b9997ee · `OPEN UNTIL` 18:30 |
| Notatka pod siatką | „The module that opened this ceremony is genuine (hard). Who holds it, only you can tell." |
| Akcje | `Connect my module` · `Decline` |
| Koszt | *What joining leaves in your module* — jak w E3. *What you cannot undo* — once the key is sealed, it cannot be taken back from the other modules. |

### E6 — Odcisk

Jedyny ekran z dużym cieniem (`.card.lifted`): tu zapada decyzja.

```
FINGERPRINT
Five modules are seated. Compare the words before anyone goes on.

┌──────────────────────────────────────────────────────────────┐
│   1 copper    2 lantern    3 orbit                           │
│   4 walnut    5 static     6 meadow                          │
│                                                              │
│   Read them aloud on a call. All five people should hear     │
│   the same six words. If one differs, stop.                  │
│                                                              │
│   [ The words match ]        [ Stop the ceremony ]           │
└──────────────────────────────────────────────────────────────┘

 PAIRS    round 1: seats 1 + 2 · seats 3 + 4      round 2: (1,2) + (3,4)      round 3: (1..4) + seat 5
 You are paired with seat 2 — Bartek, #01236a11c09d4470ee.

 MATCHED BY   ● 1 Ann   ● 2 Bartek   ○ 3   ○ 4   ○ 5
```

- Słowa są w mono, ponumerowane, bez koloru. Zielona pigułka pojawia się dopiero przy „Matched by".
- Pod spodem drzewo (rozdz. 4) w stanie „przed rundami" — widać, kto z kim jest w parze. To ma
  znaczenie dla ryzyka zmowy pary: uczestnik wie, czyjemu modułowi ufa najbardziej.
- `Stop the ceremony` jest rdzawy i kończy ceremonię dla wszystkich.
- Koszt (`.item`): *Why this step is yours* — „The modules prove they are genuine. They cannot prove
  whose they are. The six words are how you check that the five modules here are the five you meant."

### E7 — Rundy

| | |
|---|---|
| Eyebrow | `ROUNDS` |
| Nagłówek | „Round 2 of 3 is running." |
| Główna treść | Drzewo ceremonii (rozdz. 4), stan na żywo |
| Obok | Dziennik w mono, jedna linia na zdarzenie: `12:41:07  round 1  key (1,2) derived — matches seat 2` |
| Pasek | `.progress`: wykonane rundy / wszystkie |
| Akcja | tylko `Stop the ceremony` |
| Linia pod nagłówkiem | „Keep this page open. Your module is doing its part." |

Rundy trwają sekundy; ekran nie ma animacji wejścia, zmienia się tylko stan węzłów.

### E8 — Zapieczętowano

```
RECORD
The same key is now sealed in five modules.

┌ KEY ID ──────────────────────┬ TYPE ─────────┬ LABEL ──────────┐
│ 0d938a360bd948fe58b08e41c90… │ AES256        │ Backup KEK      │
├ MADE ────────────────────────┼ ROUNDS ───────┼ ATTESTED BY ────┤
│ 26 Nov 2026, 12:41           │ 3             │ 5 of 5 modules  │
└──────────────────────────────┴───────────────┴─────────────────┘
 Each module has signed that it holds this key. No copy exists outside them.

 IN YOUR MODULE
 KEY                       TYPE                      WHAT IT IS                 
 KO session 9f2c…          ATT,PKEY,ECDH,CURVE448    session key — kept
 KO node 9f2c… (1,2)       PKEY,ECDH,CURVE448        working key — not needed
 KO node 9f2c… (1..4)      PKEY,ECDH,CURVE448        working key — not needed
 Backup KEK                AES256                    the new key — derived, no ATT

 TRAIL   Backup KEK ◄ node (1..4) ◄ node (1,2) ◄ session key      (in the module's signed log)

 [ Download the ceremony record ]   [ Remove the working keys ]
```

- KID pokazany w całości, z przyciskiem kopiowania.
- `Remove the working keys` prosi o osobny, krótki token `keymgmt:del` i mówi to przed kliknięciem.
- Koszt (`.item`): *What this key is not* — „It is a copy in each module, not a share. Any one of the
  five can use it alone, and it cannot be taken back from a module that is lost."
  *What the record proves* — „Five genuine modules signed the same key id over the same ceremony."

### E9 — Zatrzymano

| | |
|---|---|
| Nagłówek | „The ceremony stopped in round 2. No key was made." |
| Powód (jedno zdanie, konkret) | „Seat 4 announced a public key that seat 3 did not compute." · „Seat 5 left before its module attested the key." · „Seat 2 stopped the ceremony at the fingerprint." · „The ceremony ran out of time." |
| Co zostało | Tabela jak „In your module" z E8 — tylko to, co faktycznie powstało |
| Akcje | `Remove what was left` · `Open a new ceremony` |

---

## 4. Wizualizacja: drzewo ceremonii

Jedna figura używana trzy razy — na E6 (pary), E7 (przebieg), E8 (wynik) — żeby oko nie uczyło się
trzech obrazków.

```
 ROUND 3                          ┌──────────────────┐
                                  │ AES256           │
                                  │ Backup KEK       │
                                  └──┬────────────┬──┘
 ROUND 2               ┌─────────────┴──┐         │
                       │ working key    │         │
                       └──┬──────────┬──┘         │
 ROUND 1        ┌─────────┴──┐   ┌───┴────────┐   │
                │ working key│   │ working key│   │
                └─┬────────┬─┘   └─┬────────┬─┘   │
 SESSION    ┌─────┴┐  ┌────┴─┐  ┌──┴───┐  ┌─┴────┐  ┌──┴───┐
 KEYS       │ 1 Ann│  │2 Bar.│  │3 Ewa │  │4 Jan │  │5 Ola │
            └──────┘  └──────┘  └──────┘  └──────┘  └──────┘
```

| Element | Wygląd |
|---|---|
| Liść | Kafel modułu: numer miejsca, podana nazwa (sans), numer seryjny (mono, w szczegółach) |
| Węzeł | Mniejszy kafel „working key"; po kliknięciu jego klucz publiczny jako `blob` |
| Korzeń | Kafel z typem i etykietą klucza wynikowego |
| Stan: czeka | Obrys neutralny (`--rule-firm`), tekst `--muted` |
| Stan: liczy się | Obrys `--sealed-line`, przerywany; bez wypełnienia |
| Stan: w module | Wypełnienie `--sealed-soft`, obrys `--sealed-line`, tekst `--sealed` |
| Stan: niezgodność | Wypełnienie `--exposed-soft`, obrys `--exposed-line` — tylko węzeł, na którym stanęło |
| Twoja ścieżka | Grubsza linia od twojego liścia do korzenia — waga, nie kolor |
| Etykiety poziomów | Mono, wersaliki, po lewej (`ROUND 1`…) |

Na wąskim ekranie drzewo zamienia się w listę rund: „Round 1 — seats 1 + 2 · seats 3 + 4",
każda z tą samą pigułką stanu. Informacja jest ta sama, bez przewijania w bok.

---

## 5. Stany ceremonii

| Stan | Co widać | Wyjście |
|---|---|---|
| `open` | E4, licznik miejsc | N miejsc zajętych → `seated`; czas → `stopped` |
| `seated` | E6 | N zgód → `running`; czyjeś „Stop" → `stopped` |
| `running` | E7 | wszystkie rundy → `confirming`; niezgodność / wyjście uczestnika → `stopped` |
| `confirming` | E7, nagłówek „The modules are signing the new key." | N atestacji → `sealed`; brak którejś → `stopped` |
| `sealed` | E8 | — |
| `stopped` | E9 | — |

Zamknięcie karty przeglądarki gubi token, nie miejsce: po powrocie przez ten sam link i ponownym
odblokowaniu modułu klient wraca na swoje miejsce (klucz sesji jest w module, numer miejsca w pamięci
przeglądarki). W stanie `running` nieobecność zatrzymuje ceremonię.

---

## 6. Komunikaty błędów — wzorzec

Błąd mówi, co się stało i co dalej; kod HTTP modułu nie jest komunikatem.

| Sytuacja | Tekst |
|---|---|
| Moduł: 409, magazyn kluczy pełny | „The module has no room for another key. Remove a key in the Manager and try again." |
| Moduł: 412 (CORS) | „The module does not accept this site. Add keys.encedo.com to its allowed origins in the Manager." |
| Token wygasł w trakcie | „The module signed you out. Unlock it again; your seat is kept." |
| Wszystkie miejsca zajęte | „Every seat is taken. If one of them should be yours, tell the person who sent the link." |
| Link bez części po `#` | „This link is incomplete. Ask for it again and copy all of it." |
| Telefon odrzucił | „The phone declined the request." |

---

## 7. Czego interfejs celowo nie robi

- Nie pokazuje wyniku sprawdzenia atestacji jako samej zielonej kropki — każdy punkt da się rozwinąć.
- Nie ukrywa odrzuconych modułów ani powodu zatrzymania.
- Nie pozwala pominąć odcisku: bez N potwierdzeń rundy nie ruszą.
- Nie prosi o scope'y „na zapas"; usuwanie kluczy roboczych to osobna, jawna zgoda.
- Nie przechowuje tokenu ani hasła poza pamięcią karty.
- Nie udaje, że serwis jest potrzebny po ceremonii: zapis jest plikiem u uczestnika.
