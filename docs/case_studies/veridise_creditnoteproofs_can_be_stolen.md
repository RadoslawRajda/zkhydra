# Arianee — powiązanie dowodu kredytu z operacją

## Ustalenie audytu

Rozszerzenie prywatności Arianee pozwalało wystawcom używać dowodu posiadania kredytu protokołu, m.in. przy aktualizacji zasobów cyfrowych. Veridise ustalił, że udostępniony dowód mógł doprowadzić do zużycia kredytu poza operacją zamierzoną przez wystawcę. Raport klasyfikuje to ryzyko jako **Critical** i oznacza ustalenie jako **Fixed**. [Veridise, *Full-Privacy Extension ZK Circuits*, §4.1.1, V-ARIA-VUL-001, s. 12–14 PDF](https://github.com/zksecurity/zkbugs/blob/a0eed744ba1a816acaa2fae597f4e79b4fd01aea/reports/documents/veridise-arianee.pdf)

## Przyczyna i rodzina

Protokół weryfikował dowód prawa do zasobu oraz dowód uprawnienia do zużycia kredytu, ale nie wymagał, aby oba dowody dotyczyły tej samej zamierzonej operacji. To rodzina **E** w taksonomii badania (powiązanie elementów systemu). Poprawka powiązała dowody wspólnym skrótem intencji transakcji. Raport potwierdza ją w commitach `095a366` i `f95260c`. [Veridise, §4.1.1, V-ARIA-VUL-001, s. 12–14 PDF](https://github.com/zksecurity/zkbugs/blob/a0eed744ba1a816acaa2fae597f4e79b4fd01aea/reports/documents/veridise-arianee.pdf)

Dzień publicznego ujawnienia — `UNVERIFIED`. Raport jest datowany na 17 lipca 2024 r. Faktyczne wykorzystanie i kwota zagrożonych środków — `UNVERIFIED`.

## Wyniki narzędzi

Oba tryby analizowały weryfikator kredytu. W `direct` była to instancja `CreditVerifier(3)`, w `original` instancja `CreditVerifier(30)`. Zakres `full_project` obejmował zależności oryginalnego punktu wejścia. Poza nim znajdował się kontrakt zestawiający dowody. [Wejście direct](../../data/raw/output/circom-security-direct-20261206T013713Z/veridise_creditnoteproofs_can_be_stolen/direct/target.json) · [Wejście original](../../data/raw/output/circom-security-original-20261206T013713Z/veridise_creditnoteproofs_can_be_stolen/original/target.json)

Wyniki dotyczą wersji `vulnerable`. Tabela odtwarza ocenę pierwotną sprzed niezależnej kontroli próby. Każda zmiana decyzji wymaga udokumentowanej niezależnej oceny. [Rejestr uruchomień](../../results/runs_final.csv) · [Dziennik ocen](../../review/adjudication_log.csv)

| Narzędzie | Tryb | Wynik surowy | Ocena detekcji | Zapis wykonania |
| --- | --- | --- | --- | --- |
| `circomspect` | `direct` | `no_report` | `out_of_scope_by_design` | [No issues found.](../../data/raw/output/circom-security-direct-20261206T013713Z/veridise_creditnoteproofs_can_be_stolen/direct/circomspect/raw.txt#L2) |
| `circomspect` | `original` | `reported` | `out_of_scope_by_design` | [CS0004](../../data/raw/output/circom-security-original-20261206T013713Z/veridise_creditnoteproofs_can_be_stolen/original/circomspect/raw.txt#L3) i `CS0003` |
| `circom_civer` | `direct` | `tool_failure` | `tool_failure` | [P1003](../../data/raw/output/circom-security-direct-20261206T013713Z/veridise_creditnoteproofs_can_be_stolen/direct/circom_civer/raw.txt#L4) — kompilator CIVER 2.1.6 odrzucił pragma 2.1.8 |
| `circom_civer` | `original` | `tool_failure` | `tool_failure` | [P1003](../../data/raw/output/circom-security-original-20261206T013713Z/veridise_creditnoteproofs_can_be_stolen/original/circom_civer/raw.txt#L4) — kompilator CIVER 2.1.6 odrzucił pragma 2.1.8 |
| `conscs` | `direct` | `no_report` | `out_of_scope_by_design` | [CONSTRAINED!](../../data/raw/output/circom-security-direct-20261206T013713Z/veridise_creditnoteproofs_can_be_stolen/direct/conscs/raw.txt#L2) |
| `conscs` | `original` | `no_report` | `out_of_scope_by_design` | [CONSTRAINED!](../../data/raw/output/circom-security-original-20261206T013713Z/veridise_creditnoteproofs_can_be_stolen/original/conscs/raw.txt#L2) |
| `ecneproject` | `direct` | `no_report` | `out_of_scope_by_design` | [sound constraints (No trusted functions needed!)](../../data/raw/output/circom-security-direct-20261206T013713Z/veridise_creditnoteproofs_can_be_stolen/direct/ecneproject/raw.txt#L507772) |
| `ecneproject` | `original` | `no_report` | `out_of_scope_by_design` | [sound constraints (No trusted functions needed!)](../../data/raw/output/circom-security-original-20261206T013713Z/veridise_creditnoteproofs_can_be_stolen/original/ecneproject/raw.txt#L1369450) |
| `picus` | `direct` | `no_report` | `out_of_scope_by_design` | [The circuit is properly constrained](../../data/raw/output/circom-security-direct-20261206T013713Z/veridise_creditnoteproofs_can_be_stolen/direct/picus/raw.txt#L2) |
| `picus` | `original` | `no_report` | `out_of_scope_by_design` | [The circuit is properly constrained](../../data/raw/output/circom-security-original-20261206T013713Z/veridise_creditnoteproofs_can_be_stolen/original/picus/raw.txt#L2) |
| `zkfuzz` | `direct` | `tool_failure` | `tool_failure` | [Timed out](../../data/raw/output/circom-security-direct-20261206T013713Z/veridise_creditnoteproofs_can_be_stolen/direct/zkfuzz/raw.txt#L1) — limit czasu |
| `zkfuzz` | `original` | `tool_failure` | `tool_failure` | [Timed out](../../data/raw/output/circom-security-original-20261206T013713Z/veridise_creditnoteproofs_can_be_stolen/original/zkfuzz/raw.txt#L1) — limit czasu |

## Interpretacja

Veridise umiejscowił obowiązek uzgodnienia intencji na granicy dwóch dowodów i kontraktu korzystającego z nich przy autoryzacji operacji. W trybie `original` Circomspect wskazał zwiększanie indeksu pętli (`CS0004`) oraz porównanie indeksu z liczbą poziomów drzewa (`CS0003`). Oba komunikaty dotyczą wiersza 73 w `creditVerifier.circom`. Z ich treści nie wynika żaden związek z intencją drugiego dowodu. To wyjaśnia ocenę `out_of_scope_by_design` mimo surowego wyniku `reported`.

W obu wariantach skompilowana relacja R1CS miała zero wyznaczonych wyjść. Werdykty ConsCS, EcneProject i Picus dotyczą jednoznaczności tych wyjść. Obowiązek równości intencji wymaga danych z obu dowodów oraz reguły stosowanej przez ich odbiorcę. Zamrożona hipoteza E dopuszcza wykrycie przez badane narzędzia, kiedy analizowany kod realizuje takie powiązanie i pozostawia w nim obserwowalny błąd. Tutaj odpowiedni detektor musiałby objąć publiczne dane obu dowodów oraz miejsce ich wspólnej weryfikacji. Żadne z uruchomień nie dostarczyło raportu na progu `TP_strict` ani `TP_loose`. [Własności narzędzi](../03_tool_properties.md) · [Zamrożone hipotezy](../../hypotheses/hypotheses.yaml) · [Kryteria przypisania](../04_detection_criteria.md)
