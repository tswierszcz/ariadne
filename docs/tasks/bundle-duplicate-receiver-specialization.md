# Zadanie: powtórzone node_id węzłów `receiver_specialization` w bundlu research

Status: zrobione · Zgłoszone: 2026-12-06 (pilotaż Tekmerion W3-3, AntiSamy 1.6.6.1)

Naprawa (wariant a): `callgraph.Graph` zapisuje typ odbiorcy przy `AddClone` (dostępny przez `CloneReceiver`), a `buildResearchNodeIDs` i `collectResearchNodes` używają go do wyznaczenia unikalnego `node_id` i `receiver_type` również dla tranzytywnych specjalizacji nieobecnych w `apiInherited`, z zabezpieczeniem zwracającym błąd z nazwą metody przy kolizji `node_id`.

## Objaw

`ariadne research query` odrzuca cały bundle:

```
BUNDLE_CORRUPT: node id "n-0f70ca6910eb7d1feac65308" invalid or repeated
```

Błąd zgłasza walidacja indeksu (`internal/research/index.go:60`). Przez to Tekmerion Recon
nie może odpytać bundla AntiSamy i pilotaż jest zablokowany.

## Reprodukcja

Bundle: `/opt/src/tekmerion-pilot/wave3/work-as/bundle` (z `tekmerion prepare` dla
`testdata/pilot/antisamy-1.6.6.1.json` w repo tekmerion; AntiSamy z 14 jarami runtime,
m.in. `xercesImpl-2.12.2.jar`).

`req.json`:

```json
{"schema_version":"ariadne-research-query-1","analysis_id":"sha256:5fb2d6b970224cd849dbc109738bb32d7130dc8a5116a97813f2f453f5c128e1","request_id":"dbg-entries-0","operation":"entries","limits":{"max_records":64},"cursor":null}
```

```bash
bin/ariadne research query -bundle /opt/src/tekmerion-pilot/wave3/work-as/bundle -request req.json -out out.json
```

## Co jest w bundlu

`nodes.jsonl` zawiera 4 node_id, każdy dokładnie dwa razy, a oba rekordy w parze są
identyczne pole po polu:

| node_id | metoda |
|---|---|
| `n-0f70ca6910eb7d1feac65308` | `characters(Ljava/lang/String;)V` |
| `n-9c0c0aa1e7d5622395ff2da3` | `<init>(Lorg/apache/xml/serialize/OutputFormat;)V` |
| `n-c1a93bcc77dbaddefb6a1737` | `printHex(I)V` |
| `n-c8cb0e654c5b504290bc5c51` | (czwarta metoda tej samej klasy) |

Wspólne cechy wszystkich czterech:
- `node_kind: "receiver_specialization"`, `receiver_type: "unknown"`;
- klasa `org.apache.xml.serialize.BaseMarkupSerializer` z `xercesImpl-2.12.2`
  (`instance_id` `c-a6f02269d469cfe5`, `class_sha256` `sha256:434db128…`).

Wejście jest poprawne: ta klasa jest tylko w jednym jarze, a jej plik class ma 64 metody
bez duplikatów. Zależności nie da się wyrzucić, bo AntiSamy importuje `org.apache.xerces`
bezpośrednio.

## Prawdopodobna przyczyna

`cmd/ariadne/research_bundle.go`, `buildResearchNodeIDs` (ok. l. 148–160):

```go
if o := g.Origin(uint32(id)); o != uint32(id) {
    recv := strings.Join(st.apiInherited[uint32(id)], ",")
    nodeID[id] = rid("n-", key, "@", recv)
}
```

Id specjalizacji zależy tylko od `key` i od listy `apiInherited`. Graf ma co najmniej dwa
różne węzły specjalizacji tej samej metody (różne `id`, to samo `key`) i oba mają pustą
listę `apiInherited`. Oba dostają więc to samo id `rid("n-", key, "@", "")`. Później
`collectResearchNodes` (ok. l. 277–285) zamienia pustą listę na `"unknown"`, więc w bundlu
oba rekordy są identyczne.

Do ustalenia: dlaczego graf tworzy dwie specjalizacje `BaseMarkupSerializer` bez
odziedziczonego typu API. Możliwe źródła: dwie podklasy (`HTMLSerializer`/`XHTMLSerializer`,
`XMLSerializer`), z których żadna nie jest typem API wejścia, albo ta sama specjalizacja
utworzona dwa razy.

## Do zrobienia

1. Ustal, które węzły grafu (`id`, `g.Origin(id)`, typ odbiorcy, z którego powstały)
   kolidują dla `BaseMarkupSerializer`.
2. Napraw jedno z dwóch:
   - **id ma rozróżniać specjalizacje.** Do `rid` dodaj typ odbiorcy, dla którego graf
     stworzył specjalizację, nawet gdy `apiInherited` jest puste. Wtedy `receiver_type` w
     rekordzie też ma podawać ten typ zamiast `"unknown"`. Albo:
   - **graf nie tworzy podwójnych specjalizacji.** Jeśli to rzeczywiście ten sam węzeł
     logicznie, scal je w grafie razem z krawędziami i wywołaniami.

   Nie wystarczy samo pominięcie powtórzonego rekordu przy zapisie: krawędzie, wywołania i
   rooty z drugiego węzła odwoływałyby się wtedy do węzła o innej treści.
3. Dodaj zabezpieczenie przy budowaniu bundla: jeśli dwa różne `id` grafu dostaną ten sam
   node_id, `research index` ma zgłosić błąd z nazwą metody. Problem ma wychodzić przy
   budowaniu, a nie dopiero przy `research query`.

## Kryteria akceptacji

- Test regresyjny w `cmd/ariadne`: dwie podklasy dziedziczą metodę po wspólnej klasie
  bazowej, a żadna z nich nie jest typem API. Bundle przechodzi walidację indeksu i
  wszystkie node_id są unikalne.
- `research query` (`entries`, `callers`, `paths`) działa na bundlu AntiSamy z sekcji
  Reprodukcja. `nodes.jsonl` nie ma powtórzonych `node_id`; można to sprawdzić tak:
  `jq -r .node_id nodes.jsonl | sort | uniq -d` nie zwraca nic.
- Wszystkie dotychczasowe testy przechodzą: `go test ./...`.
- Jeśli zmienia się postać `receiver_type`, kontrakt w `docs/research-interface`
  opisuje nową wartość.

## Jak sprawdzić w Tekmerionie

Po naprawie przebuduj `bin/ariadne`, potem w `/opt/src/tekmerion-pilot/wave3` usuń
`work-as`, uruchom ponownie `prepare` i `recon` dla projektu AntiSamy, a następnie
kontynuuj pilotaż (hunt → experiment → validate).
