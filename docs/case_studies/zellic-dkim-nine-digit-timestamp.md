# ZK Email — dekodowanie znacznika czasu DKIM

## Ustalenie audytu

Obwód uwierzytelniania poczty ZK Email odczytywał znacznik czasu z nagłówka DKIM, a kontrakt mógł wymagać, aby kolejne znaczniki czasu rosły. Zellic ustalił, że obwód mógł zawyżyć wartość odczytaną ze starszego podpisu. Przy aktywnej kontroli kolejności zawyżona wartość zapisana w kontrakcie mogła blokować akceptację kolejnych dowodów. Zellic ocenił ważność ustalenia jako **Low**. [Zellic, *ZK Email Comprehensive Security Assessment*, §3.9, s. 28–29 PDF](https://zk.email/blog-media/zkemail-audit/zellic-audit-report.pdf)

## Przyczyna i rodzina

Ekstrakcja znacznika dopuszczała wynik krótszy niż bufor przekazywany do konwertera. Konwerter zakładał, że każdy bajt jest cyfrą dziesiętną, i uwzględniał w obliczeniu również bajt dopełnienia. To rodzina **B** w taksonomii badania (błędna semantyka konwersji). Raport wskazuje poprawkę w commicie `b7fc2f6f`, która sprawdza poprawność bajtów cyfr. [Zellic, §3.9, s. 28–29 PDF](https://zk.email/blog-media/zkemail-audit/zellic-audit-report.pdf)

Dzień publicznego ujawnienia — `UNVERIFIED`. Raport jest datowany na 30 sierpnia 2024 r. Faktyczne wykorzystanie i kwota zagrożonych środków — `UNVERIFIED`.

## Wyniki narzędzi

Tryb `direct` obejmował lokalny przypadek `Digit2Int(10)`, a `original` oryginalny obwód `EmailAuth(121, 17, 1024, 605, 0)` i jego zależności. Klasyfikacja `input_scope=full_project` opisuje wariant `original`. Lokalny plik użyty w trybie `direct` nie zmienia tej klasyfikacji na `local_wrapper`. [Wejście direct](../../data/raw/output/circom-security-direct-20261206T013713Z/zellic-dkim-nine-digit-timestamp/direct/target.json) · [Wejście original](../../data/raw/output/circom-security-original-20261206T013713Z/zellic-dkim-nine-digit-timestamp/original/target.json)

Wyniki dotyczą wersji `vulnerable`. Tabela odtwarza ocenę pierwotną sprzed niezależnej kontroli próby. Każda zmiana decyzji wymaga udokumentowanej niezależnej oceny. [Rejestr uruchomień](../../results/runs_final.csv) · [Dziennik ocen](../../review/adjudication_log.csv)

| Narzędzie | Tryb | Wynik surowy | Ocena detekcji | Zapis wykonania |
| --- | --- | --- | --- | --- |
| `circomspect` | `direct` | `no_report` | `out_of_scope_by_design` | [No issues found.](../../data/raw/output/circom-security-direct-20261206T013713Z/zellic-dkim-nine-digit-timestamp/direct/circomspect/raw.txt#L2) |
| `circomspect` | `original` | `no_report` | `out_of_scope_by_design` | [No issues found.](../../data/raw/output/circom-security-original-20261206T013713Z/zellic-dkim-nine-digit-timestamp/original/circomspect/raw.txt#L2) |
| `circom_civer` | `direct` | `no_report` | `out_of_scope_by_design` | [All components satisfy weak safety](../../data/raw/output/circom-security-direct-20261206T013713Z/zellic-dkim-nine-digit-timestamp/direct/circom_civer/raw.txt#L10) |
| `circom_civer` | `original` | `tool_failure` | `tool_failure` | [Timed out](../../data/raw/output/circom-security-original-20261206T013713Z/zellic-dkim-nine-digit-timestamp/original/circom_civer/raw.txt#L1) — limit czasu |
| `conscs` | `direct` | `no_report` | `out_of_scope_by_design` | [CONSTRAINED!](../../data/raw/output/circom-security-direct-20261206T013713Z/zellic-dkim-nine-digit-timestamp/direct/conscs/raw.txt#L2) |
| `conscs` | `original` | `tool_failure` | `tool_failure` | [circom compile timed out](../../data/raw/output/circom-security-original-20261206T013713Z/zellic-dkim-nine-digit-timestamp/original/scratch/compile.log#L1) — wspólna kompilacja, analizator nie wystartował |
| `ecneproject` | `direct` | `no_report` | `out_of_scope_by_design` | [sound constraints (No trusted functions needed!)](../../data/raw/output/circom-security-direct-20261206T013713Z/zellic-dkim-nine-digit-timestamp/direct/ecneproject/raw.txt#L90) |
| `ecneproject` | `original` | `tool_failure` | `tool_failure` | [circom compile timed out](../../data/raw/output/circom-security-original-20261206T013713Z/zellic-dkim-nine-digit-timestamp/original/scratch/compile.log#L1) — wspólna kompilacja, analizator nie wystartował |
| `picus` | `direct` | `no_report` | `out_of_scope_by_design` | [The circuit is properly constrained](../../data/raw/output/circom-security-direct-20261206T013713Z/zellic-dkim-nine-digit-timestamp/direct/picus/raw.txt#L2) |
| `picus` | `original` | `tool_failure` | `tool_failure` | [circom compile timed out](../../data/raw/output/circom-security-original-20261206T013713Z/zellic-dkim-nine-digit-timestamp/original/scratch/compile.log#L1) — wspólna kompilacja, analizator nie wystartował |
| `zkfuzz` | `direct` | `no_report` | `out_of_scope_by_design` | [No Counter Example Found](../../data/raw/output/circom-security-direct-20261206T013713Z/zellic-dkim-nine-digit-timestamp/direct/zkfuzz/raw.txt#L526) |
| `zkfuzz` | `original` | `tool_failure` | `tool_failure` | [Timed out](../../data/raw/output/circom-security-original-20261206T013713Z/zellic-dkim-nine-digit-timestamp/original/zkfuzz/raw.txt#L1) — limit czasu |

## Interpretacja

Zellic wskazał różnicę między rzeczywistą długością znacznika a szerokością bufora konwertera. Dla ustalonych bajtów konwerter wytwarza jeden wynik, także gdy traktuje dopełnienie jako cyfrę. CIVER potwierdził jednoznaczność wyjść obu sprawdzonych komponentów przy ustalonych wejściach. ConsCS, EcneProject i Picus oceniały tę własność dla wyjścia skompilowanego obwodu. Te własności dopuszczają deterministyczne obliczenie błędnej wartości. Reguły Circomspect nie opisywały formatu czasu. zkFuzz zakończył bezpośrednie przeszukiwanie bez kontrprzykładu dla zgodności obliczenia świadka z ograniczeniami. Obliczenie świadka i ograniczenia mogą realizować tę samą błędną konwersję.

Detektor musiałby odnieść wynik konwersji do reguły dziesiętnego odczytu znacznika z nagłówka i rozróżnić cyfry od dopełnienia. W trybie `original` wspólny limit czasu kompilacji zatrzymał przygotowanie R1CS dla trzech analizatorów. CIVER i zkFuzz miały odrębne przekroczenia limitu czasu. Zarejestrowano pięć awarii wykonania, w tym trzy wynikające z jednego zdarzenia. W tym przypadku żadna ocena nie spełniała progu `TP_strict` ani `TP_loose`. [Własności narzędzi](../03_tool_properties.md) · [Zamrożone hipotezy](../../hypotheses/hypotheses.yaml) · [Kryteria przypisania](../04_detection_criteria.md)
