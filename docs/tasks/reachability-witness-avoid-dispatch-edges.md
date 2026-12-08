# Zadanie: ścieżka-świadek w `reachability` nie unika krawędzi dispatch spójnie z flagami

Status: zrobione · Zgłoszone: 2026-12-07 (pilotaż Tekmerion W3-3, Spring Data JPA 1.10.2, query-injection / CVE-2016-6652)

Naprawa: `witness()` w `internal/research/query_reach.go` rejestruje użycie krawędzi `client_dispatch`/`supplied_dispatch` wzdłuż całej ścieżki; w `entries()` po obliczeniu flag all-paths wpisy z rozbieżnością są naprawiane przez `repairDispatchWitnesses` w kolejności `avoid-both > avoid-supplied > avoid-client` (skrzyżowanej z `app_only > full` i `noCHA > CHA`, przy czym unikanie dispatch przeważa nad `app_only > full`, uzgadniając zakres ze self-checkiem all-paths w `check.go`). `index.go` śledzi osobno `hasClientDispatch` i `hasSuppliedDispatch`, a faza naprawy reużywa `nextNoSupplied`/`nextNoClient` z fazy klasyfikacji.

## Objaw

Tekmerion Recon odrzuca całą odpowiedź `reachability`:

```
tekmerion: unusable Ariadne reachability evidence: response evidence: path labels differ from edges
```

Walidacja Tekmeriona (`internal/ariadne/evidence.go:178`) wymaga, by dla **nieuciętej** ścieżki-świadka agregowane flagi wpisu zgadzały się z krawędziami ścieżki:

```go
if path["truncated"] == false {
    if len(chars) != len(array(e["character"])) ||
       e["client_dispatch"] != client ||      // client = OR(krawędzie.client_dispatch)
       e["supplied_dispatch"] != supplied {    // supplied = OR(krawędzie.supplied_dispatch)
        return bad("path labels differ from edges")
    }
}
```

Dla wpisu, którego `supplied_dispatch = false`, zwrócona ścieżka-świadek zawiera krawędź
z `supplied_dispatch = true`. `character` jest OK (porównywana jest długość unii). Problem
blokuje **cały** Recon (jeden niespójny wpis przerywa walidację), nawet gdy dotyczy wpisu
niezwiązanego z celem pilotażu.

## Reprodukcja

Bundle (z `tekmerion prepare` dla Spring Data JPA 1.10.2.RELEASE):
`/opt/src/tekmerion-pilot/wave3/work-sdj/bundle`

Zapytanie (zapisane przez rejestrator Tekmeriona):
`/opt/src/tekmerion-pilot/wave3/recon-sdj/ariadne-invocations/0001-recon-property-effect-reach-0/request.json`
— `operation: reachability`, `roots: {"selection":"indexed"}`, lista `targets` (sinki efektu).

```
ariadne research query \
  -bundle /opt/src/tekmerion-pilot/wave3/work-sdj/bundle \
  -request /opt/src/tekmerion-pilot/wave3/recon-sdj/ariadne-invocations/0001-recon-property-effect-reach-0/request.json \
  -out /tmp/resp.json -verify full
```

`-verify full` **przechodzi** — odpowiedź jest wewnętrznie spójna wg semantyki Ariadne
(flagi = „wszystkie ścieżki"; `internal/research/check.go:735` liczy
`want := !reaches(unikając krawędzi dispatch)`). To potwierdza, że to nie błąd flagi, tylko
**wybór ścieżki-świadka** niespójny z flagą.

Konkretny wpis (`results[0].entries[114]`):
- root: `org.springframework.data.jpa.domain.support.AuditingEntityListener#touchForCreate(Ljava/lang/Object;)V` (`n-c27d1f27a3341e4bb0039170`), pass `app_only`
- flagi wpisu: `supplied_dispatch = false`, `client_dispatch = false`
- pierwsza krawędź ścieżki `e-faa9ae12e7315e5db73fc4b3`: `from touchForCreate → to ObjectFactoryCreatingFactoryBean$TargetBeanObjectFactory#getObject`, `basis cha`, `character heuristic`, **`supplied_dispatch = true`**

Czyli: wpis ma `supplied_dispatch = false` (istnieje ścieżka omijająca krawędzie supplied),
ale wybrany świadek i tak przechodzi przez taką krawędź (heurystyczną, CHA).

## Przyczyna

`internal/research/query_reach.go`, funkcja `entries(...)` (ok. L314–395):

1. **Wybór świadka** (L325): warianty tylko `{pass, noCHA}` —
   `{"app_only",true}, {"app_only",false}, {"full",true}, {"full",false}` — pierwszy wariant,
   który dosięga roota, wyznacza `next[]`, a `witness(...)` renderuje ścieżkę. `keep` filtruje
   po osiągalności, `noCHA` (odrzuca `basis == "cha"`) i `pass` (app_only odrzuca krawędzie
   z węzła framework). **Nie unika krawędzi dispatch.**

2. **Flagi** (L368–388): osobny, dispatch-unikający reverse-BFS liczy `needs = !vis[root]` dla
   `client` i `supplied` niezależnie — po **całym** osiągalnym grafie (bez ograniczenia
   `pass`/`noCHA`).

Oba procesy są rozłączne, więc root z `supplied_dispatch = false` może dostać świadka, który
przypadkiem przechodzi przez krawędź supplied (tu: heurystyczną CHA). Komentarz w analogicznym
kodzie ekspozycji (`internal/reach/exposure.go` ~L315) deklaruje intencję „the example path
avoids both kinds of stand-in edges when it can" — w `reachability` ta intencja nie jest
realizowana.

## Kontrakt, który trzeba spełnić

Dla **nieuciętej** ścieżki Tekmerion wymaga (evidence.go:178):
`entry.client_dispatch == OR(krawędzie.client_dispatch)` oraz
`entry.supplied_dispatch == OR(krawędzie.supplied_dispatch)`.
`character` już się zgadza (sprawdzana długość unii). Flagi mają pozostać semantyką
„wszystkich ścieżek" — zmienia się tylko **którą** reprezentatywną ścieżkę się raportuje.

## Naprawa (rekomendacja: wybór świadka)

Wybieraj świadka tak, by **per-flaga niezależnie** unikał krawędzi danego rodzaju dispatch,
gdy taka ścieżka istnieje. Ponieważ „osiągalny unikając krawędzi X" ⟺ „flaga X = false"
(to ta sama definicja, co liczenie flag), świadek i flagi stają się spójne z konstrukcji.

Konkretnie w `entries()` rozszerz wariant o dwie osie unikania dispatch i uporządkuj
preferencje: **avoid-both > avoid-supplied > avoid-client > avoid-none** (skrzyżowane z
istniejącym `pass` i `noCHA`). W `keep` dodaj, dla wariantu z unikaniem:
`if avoidSupplied && ed.SuppliedDispatch { return false }` oraz analogicznie dla client.
Pierwszy osiągalny wariant per root wyznacza świadka; root, który naprawdę *potrzebuje*
danej krawędzi (flaga true), nie dosięgnie wariantu ją unikającego i spadnie do dopuszczającego
— dokładnie wtedy obecność krawędzi w świadku jest zgodna z flagą true.

Sprawdzenie dla 4 kombinacji (client×supplied) pokazuje spójność w każdej (np. client=true,
supplied=false → wygrywa „avoid-client"? nie — avoid-client odrzuca krawędzie client, a root
ich potrzebuje → nieosiągalny; wygrywa „avoid-supplied": unika supplied (OR=false=flaga),
dopuszcza client (OR=true=flaga). ✓).

### Uwaga o zakresie (ważne!)

Flagi (krok 2) liczone są po **całym** osiągalnym grafie, a świadek jest wybierany
`pass`-first (app_only przed full). Jeśli ścieżka unikająca danej krawędzi istnieje tylko w
`full`, a świadek wyjdzie z `app_only`, znów będzie niespójność. Dlatego przy wdrożeniu
**uzgodnij zakres**: albo licz flagę w tym samym `pass`/`noCHA`, z którego pochodzi świadek,
albo wyznaczaj flagę wprost z ostatecznie wybranego świadka (OR po jego krawędziach) —
zachowując przy tym „wszystkie ścieżki" dla statusu/werdyktu. Najprościej: preferencja
unikania dispatch powinna móc przeważyć nad `pass` dla tych wymiarów, których flaga jest false.

### Alternatywa

Zostaw flagi „wszystkie ścieżki po pełnym grafie", ale raportuj świadka unikającego krawędzi
dispatch dla wymiarów o fladze false (dispatch-avoidance przeważa nad app_only>full dla tych
wymiarów). Efekt na kontrakt Tekmeriona identyczny.

## Weryfikacja

1. Test jednostkowy w `internal/research` (lub `internal/reach`): root ma krótszą ścieżkę
   przez krawędź `supplied_dispatch`/`client_dispatch` ORAZ dłuższą ścieżkę ją omijającą;
   asercja: raportowany świadek omija krawędź, a `OR(krawędzie flag) == flaga wpisu`.
2. `-verify full` nadal zielone (self-check all-paths nienaruszony: `check.go:735`).
3. Przebuduj `bin/ariadne`, potem end-to-end w Tekmerionie:
   ```
   <tekmerion> recon -work /opt/src/tekmerion-pilot/wave3/work-sdj \
     -ariadne /opt/src/ariadne/bin/ariadne -state /tmp/recon-sdj-check -offline
   ```
   musi przejść bez „path labels differ from edges".

## Kontekst

Druga blokada Ariadne wykryta w pilotażach Tekmerion W3-3 (po
`bundle-duplicate-receiver-specialization.md`). Odblokowuje pilotaż 3 (query-injection,
Spring Data JPA 1.10.2 → 1.10.3, CVE-2016-6652) i każdy cel, którego ścieżki-świadkowie mają
heurystyczne krawędzie dispatch CHA.
