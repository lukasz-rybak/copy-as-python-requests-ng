# Copy As Python-Requests NG

Rozbudowana wersja rozszerzenia **Copy As Python-Requests** do Burp Suite. Oryginał (Silent
Signal / fork PortSwiggera) przepisuje zaznaczony request na wywołanie biblioteki `requests`
w Pythonie. Ta wersja robi to samo i dokłada:

- przepisanie **wielu** requestów naraz do jednego pliku, ze wspólnymi wartościami w słowniku,
- oznaczony znakiem `§` **payload** jako parametr funkcji, kodowany zależnie od miejsca,
- **szkielet pod typ podatności** (pętla ekstrakcji SQLi, pomiar czasu, miejsce na payload SSTI/LFI).

Rozszerzenie **samo nie eksploituje i nie skanuje**. Oddaje gotowy do uruchomienia szkielet
skryptu. Logikę specyficzną dla celu - zapytanie, wyrocznię, kontekst wstrzyknięcia - dopisujesz
Ty, w jasno oznaczonych liniach `ZMIEN`. Nic o żadnej konkretnej aplikacji nie jest w kodzie.

Oparte na pomyśle i przeznaczeniu:
- Silent Signal, `burp-requests` (Apache-2.0): https://github.com/silentsignal/burp-requests
- fork PortSwiggera, `copy-as-python-requests` (MIT): https://github.com/PortSwigger/copy-as-python-requests

Kod tego repozytorium to niezależna implementacja w Jythonie, nie fork powyższych.

## Dwa narzędzia

| Plik | Nazwa w Burpie | Do czego |
|---|---|---|
| `copy_as_python_ng.py` | Copy As Python-Requests NG | Szkielet skryptu wg typu podatności (z pętlą ekstrakcji / pomiarem czasu) |
| `copy_as_script.py` | Copy as script | Surowe przepisanie jednego lub wielu requestów na funkcje Pythona |

## Instalacja

1. Ustaw Jythona: **Settings -> Extensions -> Python environment ->
   `location of jython standalone jar`** wskazuje na `jython-standalone-2.7.x.jar`.
   Bez tego żadne rozszerzenie w Pythonie się nie wczyta.
2. **Extensions -> Installed -> Add -> Extension type: Python ->** wybierz plik `.py`.

Zrób to raz na maszynie, z której pracujesz. Rozszerzenie zostaje w konfiguracji Burpa.

## Jak oznaczyć miejsce payloadu

W edytorze Repeatera otocz znakami `§` wartość, która normalnie działa:

```
GET /catalog?item=§42§&sort=price HTTP/1.1
```

Tekst między znacznikami (tu `42`) to tylko przykład - generator go usuwa i w to miejsce
wstawia payload, kodując go zależnie od miejsca (ścieżka / query / formularz / JSON).
Jeśli nic nie zaznaczysz, skrypt i tak powstanie, z komentarzem, żebyś wskazał miejsce.

Zasada jest ta sama dla każdego typu: **miejsce payloadu bierze się z requestu** (znacznik `§`),
a sam payload to jedna linia, którą piszesz z analizy kodu - nigdy lista wariantów do zgadywania.

---

## copy_as_python_ng - szkielet wg typu podatności

Zaznacz miejsce `§...§`, prawy przycisk -> **Extensions -> Copy as Python (NG) ->** wybierz typ,
a przy SQLi/SSTI jeszcze silnik. Do schowka trafia kompletny skrypt. Alternatywnie zakładka
**Copy As Python-Requests NG**: wklej surowy request, wybierz typ/silnik, kliknij **Generuj**.

### Pokrywane typy

| Kategoria | Typ | Zależny od silnika |
|---|---|---|
| SQLi | blind boolean (po odpowiedzi) | tak |
| SQLi | blind boolean (po stanie rekordu) | tak |
| SQLi | blind czasowy (sleep) | tak |
| SQLi | error-based | tak |
| SQLi | UNION SELECT | tak |
| RCE: szablon/kod | SSTI -> RCE | tak (silnik szablonów) |
| RCE: szablon/kod | eval PHP | nie |
| RCE: szablon/kod | eval JS (Node) | nie |
| RCE: szablon/kod | OS command injection | nie |
| Deserializacja | pickle (Python) | nie |
| Deserializacja | jsonpickle | nie |
| Deserializacja | Phar (PHP) | nie |
| Deserializacja | .NET | nie |
| Pliki | path traversal / LFI | nie |
| Pliki | upload -> RCE | nie |
| Pliki | zip slip | nie |
| XML | XXE (odczyt pliku) | nie |
| Logika / auth | token resetu hasła | nie |
| Logika / auth | obejście po słabym haszu | nie |
| Logika / auth | słaby sekret / podpis | nie |
| Logika / auth | prototype pollution | nie |
| Logika / auth | mass assignment | nie |

### Silniki

- **SQL:** `mysql`, `postgres`, `mssql`, `oracle`, `sqlite`. Generator sam dobiera klocki
  składniowe silnika: `SUBSTRING`/`SUBSTR`, `ASCII`/`UNICODE`, `LENGTH`/`LEN`,
  `SLEEP`/`pg_sleep`/`WAITFOR`/`DBMS_PIPE`, `CONCAT`/`||`/`+`, `extractvalue`/`CAST`/`CONVERT`.
- **SSTI:** `thymeleaf`, `freemarker`, `velocity`, `jinja2`, `ejs`, `pug`, `handlebars`,
  `twig`, `erb`, `smarty` - payload RCE per silnik.

Stan weryfikacji silników SQL:

| Silnik | boolean | czasowy | union | error | jak sprawdzono |
|---|---|---|---|---|---|
| postgres | OK | OK | OK | OK | na żywo |
| mysql | OK | OK | OK | OK | na żywo |
| mssql | składnia | składnia | składnia | składnia | wg dokumentacji |
| oracle | składnia | składnia | składnia | składnia | wg dokumentacji |
| sqlite | składnia | brak sleep | składnia | brak | wg dokumentacji |

"składnia" = payload zbudowany wg dokumentacji silnika, niepotwierdzony na żywym silniku.
Potwierdzasz go pierwszymi dwoma testami na celu (`1=1` vs `1=2`).

### Co jest gotowe, a co uzupełniasz

Pętla ekstrakcji (wyszukiwanie binarne, pomiar czasu, iteracja po znakach) jest napisana
i identyczna dla każdej aplikacji z danym silnikiem bazy - to czysty algorytm. Uzupełniasz
tylko linie oznaczone `ZMIEN`:

- zapytanie / odczytywaną wartość,
- kontekst wstrzyknięcia (czy domknąć `'`, jaki komentarz),
- wyrocznię: co odróżnia PRAWDĘ od FAŁSZU na tym celu.

Każdy skrypt SQLi kończy się asercją `assert oracle("1=1") and not oracle("1=2")` - to Twoje
pierwsze dwa testy na celu, potwierdzające, że kontekst i wyrocznia są dobre. Skrypt bierze cel
z `sys.argv[1]`, a bez argumentu - adres z requestu.

Dlatego działa też na cel, którego nigdy nie testowano: przepisuje Twój request i wkłada
ten sam algorytm. Nowy cel = te same linie `ZMIEN` do wypełnienia.

### Szkielet z wielu zadań

Zaznacz kilka requestów w HTTP history, prawy przycisk -> Copy as Python (NG) ->
**Szkielet z zaznaczonych (wiele zadań)**. Powstaje jeden plik:

- funkcja na każdy request, z wpiętym payloadem tam, gdzie zaznaczyłeś `§`,
- wspólne wartości (ten sam klucz, cookie, token w kilku requestach) wyniesione do słownika
  `SHARED` na górze - wpisujesz je raz,
- pusty `exploit()` z listą funkcji - tu dopisujesz przepływ (kolejność, przekazanie wyników,
  warunki).

To granica bezpiecznej automatyzacji: narzędzie przepisuje to, co widać w historii, ale
kolejności i powiązań między krokami nie zgaduje.

---

## copy_as_script - przepisanie requestów

Zaznacz jeden lub wiele requestów (HTTP history albo Repeater), prawy przycisk ->
**Extensions -> Copy as script**. Do schowka trafia skrypt: jedna funkcja na request,
w kolejności zaznaczenia.

- `BASE` zamiast adresu, zbędne nagłówki wycięte, ciasteczka wstrzyknięte do sesji;
- jeśli wartość z requestu pojawiła się wcześniej w odpowiedzi innego requestu, wstawia
  `wartosc = r1.text...` i przekazuje ją dalej jako zmienną;
- fragment `§...§` (albo zaznaczony myszką) staje się parametrem `payload`, kodowanym zależnie
  od miejsca.

Logikę ataku dopisujesz sam.

---

## Granice

- Samo nie eksploituje - oddaje szkielet, atak prowadzisz Ty.
- Generuje szkielet silnika tylko dla klas, które mają generator. Klasa bez generatora
  (np. egzotyczny NoSQL/LDAP) dostaje generyczny szkielet "wiele zadań", nie dedykowany.
- Wyroczni ani zapytania narzędzie nie zgaduje - to wiedza o celu, którą zdobywasz analizą.
- Payloady dla niesprawdzonych na żywo silników potwierdzasz na celu pierwszymi dwoma testami.
