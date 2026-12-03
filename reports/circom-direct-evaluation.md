# Ocena benchmarku Circom direct — 3 grudnia 2026

## Zakres i kryterium

To jest ocena **wykonania i zgodności wejść**, a nie pomiar skuteczności
wykrywania wszystkich opisanych podatności. `processed` oznacza zapisanie
wyników; `completed_without_findings` oznacza brak sygnału danego narzędzia,
nie brak podatności. Timeout, błąd narzędzia, nieobsługiwany profil i analiza
częściowa nie są wynikami negatywnymi. Surowe wyniki i artefakty pozostają w
`output/`, które nie jest śledzone przez Git.

| Miara | Przed naprawą | Kontrolny przebieg po naprawie |
|---|---:|---:|
| Wspólne ze zkbugs, status/liczba ustaleń | 145/180 komórek | 179/180 znormalizowanych; 178/180 surowych |
| Wspólne, identyczne R1CS i SYM | 23/30 | 30/30 |
| Własne, skompilowane | 15/16 | 16/16 |
| Własne, zapisane wyniki narzędzi | 96/96, lecz liczne błędy wejścia i Ecne | 96/96; rozliczenie poniżej |

Kontrolna para 30 przypadków: [raport](../output/circom-security-controlled-20261203T001518Z/evaluation.md),
[porównanie 180 komórek](../output/circom-security-controlled-20261203T001518Z/comparison/README.md),
[audyt źródeł](../output/circom-security-controlled-20261203T001518Z/source_audit/README.md),
[powtórzenia](../output/circom-security-controlled-20261203T001518Z/repeats_analysis/README.md).
Obie ścieżki miały ten sam obraz
`sha256:03bb1820d7f3a351b9aa39bf669cd69d78c9dd09fa46f5752f596da0b4823ea0`.

Po stronie źródeł 507/509 plików Circom było bajtowo identycznych z
przygotowanym zkbugs; dwa różniły się wyłącznie całymi liniami komentarzy.
Przy równym R1CS/SYM nie stwierdzono niewyjaśnionej różnicy wyniku
deterministycznego. Pierwsza para `target-007`/Civer nie spełnia ścisłej
zgodności: zkbugs miał zewnętrzny timeout, korpus jedno ustalenie i
wewnętrzny timeout, więc tylko wynik częściowy. Dwie kolejne pary miały
timeout po obu stronach. `target-043`/zkFuzz podawał różny indeks sygnału,
zmienny także między powtórzeniami samego zkbugs. `target-053`/Civer miał
zmienne czasy i timeouty po obu stronach. Pełne świadki i wszystkie próby są
zapisane, bez odrzucania niewygodnych wyników. Osiągnięto parzystość wejść,
parametrów i artefaktów; nie można obiecać identycznych 180 statusów w
każdym przyszłym przebiegu.

## Szesnaście przypadków własnych

Nowy przebieg: [summary](../output/circom-security-own-direct-20261203T091839Z/summary.json),
[96 komórek](../output/circom-security-own-direct-20261203T091839Z/own_analysis/cells.csv),
[hashe artefaktów](../output/circom-security-own-direct-20261203T091839Z/own_analysis/cells.json).
Wszystkie 16 przypadków mają `precompile=compiled` i komplet sześciu
wyników. Obraz jest ten sam co w kontrolnej parze; `jobs=1`, limit 600 s,
centralny Circom 2.2.3. Profil z manifestu podaje deklarację źródła, a
nie wersję binarium centralnego. Rzeczywisty R1CS/SYM jest bajtowo równy
starszemu przebiegowi dla 15 przypadków, w których stare artefakty istnieją.
`target-065` wcześniej nie kompilował się, więc nie ma pary historycznej.

W tabeli „Git” oznacza pliki z rewizji repozytorium i lokalny wrapper
zapisany w manifestie; każda rewizja i lista plików z SHA-256 jest w
`corpora/circom-security/cache/manifest-sources/prepared/*/sources.json`.
„2.1.6 → 2.2.3” oznacza deklarację manifestu → rzeczywisty centralny
kompilator. Wszystkie przypadki poza `target-085` używają BN254; `target-085`
używa Goldilocks, potwierdzonego z nagłówka R1CS.

| ID / przypadek / raport | Badana własność i zakres direct | Źródło i profil | Niezależny dowód wejścia; wykonanie i trafienie |
|---|---|---|---|
| 061 [OXOR C-01](https://oxor-io.github.io/public_audits/Privacy%20Pools/Privacy%20Pools%20v1%20Audit%20Report.pdf) | Niejednoznaczny świadek `IsNum2Bits`; izolowane `IsNum2Bits(4)` | Git ProofOfInnocence, vendored circomlib; 2.1.6 → 2.2.3 | Wrapper instancjuje właściwy szablon; R1CS/SYM równe historycznym. Civer, ConsCS i zkFuzz: trafienia; Picus nierozstrzygnięty. Ecne zgłasza ogólną niesolidność, bez dowodu dokładnej własności. |
| 063 [OXOR M-01](https://oxor-io.github.io/public_audits/Privacy%20Pools/Privacy%20Pools%20v1%20Audit%20Report.pdf) | Niezgodność progu depozytu, `IsNum2Bits(240)` | Ten sam pinned Git i vendored circomlib; 2.1.6 → 2.2.3 | Właściwy szablon, równe historyczne artefakty. ConsCS i zkFuzz: sygnał strukturalny; Civer/Picus timeout; Ecne ogólna niesolidność. Izolowany szablon nie dowodzi wpływu na depozyt. |
| 065 [Zellic DKIM](https://zk.email/blog-media/zkemail-audit/zellic-audit-report.pdf) | Akceptacja cyfr znacznika czasu, `Digit2Int(10)` | Git ether-email-auth i integralnościowo przypięty npm `@zk-email/circuits@6.1.2`; 2.1.6 → 2.2.3 | Zgodność wersji z upstream `yarn.lock`, jeden kanoniczny circomlib; nowy R1CS/SYM. 6/6 narzędzi ukończyło bez trafienia. Pinned źródło nie ma późniejszego ograniczenia ASCII, ale brak trafienia nie obala problemu. |
| 067 [Least Authority D](https://leastauthority.com/wp-content/uploads/2026/03/Least-Authority-TACEO-OPRF-Circom-Circuits-Combined-Final-Audit-Report.pdf) | Zero w predykacie reszty kwadratowej, `IsQuadraticResidueOrZero()` | Git TACEO i vendored circomlib; 2.2.2 → 2.2.3 | Wrapper i równe historyczne artefakty; Picus daje `a=0` i dwa wyniki. Civer/zkFuzz nie obsługują pragma. |
| 069 [Least Authority C](https://leastauthority.com/wp-content/uploads/2026/03/Least-Authority-TACEO-OPRF-Circom-Circuits-Combined-Final-Audit-Report.pdf) | Walidacja podgrupy BabyJubJub, `BabyJubJubCheck` oraz `BabyJubJubCheckInCorrectSubgroup` | Git TACEO i vendored circomlib; 2.2.2 → 2.2.3 | Kompilacja 1364 ograniczeń, równe historyczne artefakty. Bez trafienia. Circomspect i Civer odrzucają składnię typowanego sygnału; dodatkowy smoke z prekompilacją klasyfikuje je jako `unsupported_profile`, a nie ustalenia. zkFuzz również nie obsługuje pragma. |
| 071 [Hexens ETRP-16](https://hexens.io/audit-reports/avacloud-circuits-apr-2025) | Brak walidacji punktu krzywej, `BabyScalarMul()` | Git EncryptedERC; 2.1.9 → 2.2.3 | Wrapper jest bajtowo równy odpowiedniemu ciału upstream; równe historyczne artefakty. Dwie uwagi Circomspect dotyczą pętli, nie walidacji punktu. Civer nie obsługuje pragma; Picus/zkFuzz timeout. Brak trafienia. |
| 073 [SealedSwap zero secret](https://github.com/gloamtrade/gloam/blob/main/contracts/audit/REMEDIATION.md) | Brak ograniczenia niezerowego sekretu, pełny `SealedSwap(20)` | Git Gloam, circomlib 2.0.5; 2.1.6 → 2.2.3 | Wrapper instancjuje pełny szablon, równe historyczne artefakty; Civer/zkFuzz timeout, brak trafienia. Dokument naprawy jest adresem ruchomym. |
| 075 [SealedSwap rate floor](https://github.com/gloamtrade/gloam/blob/main/contracts/audit/REMEDIATION.md) | Brak zakresu `amountOutMin` dla `GreaterEqThan(252)`, ten sam pełny `SealedSwap(20)` | Ten sam pinned Git i circomlib; 2.1.6 → 2.2.3 | W źródle brak `Num2Bits` dla tej wartości; równe historyczne artefakty. R1CS/SYM **identyczne z 073**; dwa raportowane problemy, jeden analizowany obwód. Civer/zkFuzz timeout, brak trafienia. |
| 077 [ZKELLA membership](https://github.com/ZKELLA-org/zkella/blob/1eb2df129ec13dbd9f86bd80d538b2bd4becdb8d/docs/SECURITY_AUDIT_TRANCHE1.md) | Brak dowodu sąsiedztwa granicznych liści, pełny `NonMembership(32)` | Git ZKELLA, przypięty circomlib 2.0.5; 2.1.6 → 2.2.3 | Właściwy szablon, równe historyczne artefakty. 5 narzędzi bez trafienia; zkFuzz timeout. Własność semantyczna nie została rozstrzygnięta. |
| 079 [ZKELLA unshield](https://github.com/ZKELLA-org/zkella/commit/bd731d46443620abb2c2bfba529c7262308558b7) | Związanie właściciela notatki z nullifierem, pełny `Unshield` | Git ZKELLA, circomlib 2.0.5; 2.1.6 → 2.2.3 | Właściwy szablon, równe historyczne artefakty. 5 narzędzi bez trafienia; zkFuzz timeout. Raport odsyła do późniejszego fixa, więc dowód dotyczy pinned starszego źródła. |
| 081 [AC-03](https://github.com/punkadillo/anoncitizen/blob/e83f04016133d336b4691cb08f7c55372ce84adf/SECURITY_AUDIT.md) | Indeks poza zakresem w `ByteSelector(1280)` | Git AnonCitizen i circomlib 2.0.5; 2.1.6 → 2.2.3 | Audyt z tej samej rewizji opisuje AC-03; wrapper instancjuje ten szablon; równe historyczne artefakty. Cztery timeouty, dwa ukończenia bez trafienia; brak rozstrzygnięcia. |
| 083 [AC-02](https://github.com/punkadillo/anoncitizen/blob/e83f04016133d336b4691cb08f7c55372ce84adf/SECURITY_AUDIT.md) | Długość zdjęcia w `PhotoHasher(64)` | Ten sam pinned Git i circomlib; 2.1.6 → 2.2.3 | Audyt z tej samej rewizji opisuje AC-02; wrapper instancjuje szablon; równe historyczne artefakty. 5 bez trafienia, zkFuzz timeout. |
| 085 [SignFp](https://github.com/0xPolygonHermez/stark-recurser/issues/11) | Nieunikalny znak dla zera, dokładny `SignFp()` | Git stark-recurser; 2.2.2 → 2.2.3, **Goldilocks** | `snarkjs r1cs info` potwierdza moduł 18446744069414584321; Picus daje poprawny świadek `a=0`, znaki 0/1. Civer nie obsługuje pragma; ConsCS/Ecne błędy pola. Nowy zkFuzz używa Goldilocks i kończy bez trafienia; wcześniejszy hit BN254 nie jest zaliczony. |
| 086 [Whitelist assert](https://github.com/nikoumba/zk_whitelist/issues/53) | `assert` zamiast ograniczenia dla równości adresów, pełny `Whitelist()` | Git zk_whitelist; 2.1.6 → 2.2.3 | Źródło ma `assert(ise.out==1)`; wrapper i równe historyczne artefakty. zkFuzz daje nierówne adresy i `ise.out=0`: trafienie. |
| 088 [Coda LessThanPower](https://eprint.iacr.org/2023/547) | `out` jest Boolean, lecz nie związany z `in`, dokładny `LessThanPower(3)` | Git ed25519-circom, zgodny z lockfile circomlib 2.0.3; 2.0.5 → 2.2.3 | Wrapper instancjuje właściwy szablon, równe historyczne artefakty. Civer, ConsCS, Picus i zkFuzz wykrywają niepowiązanie; Picus daje `in=0`, `out=0/1`. Ecne ogólna niesolidność. |
| 090 [Privacy Pools issue 7](https://github.com/EkuboProtocol/privacy-pools/issues/7) | Zakres argumentów `LessThan(252)` w `AssociationChecker(1)` | Git privacy-pools i vendored closure; 2.2.2 → 2.2.3 | Issue daje niezależny przykład; pinned źródło ma gołe porównania, wrapper instancjuje checker; równe historyczne artefakty. Civer nie obsługuje pragma, zkFuzz timeout, brak trafienia. |

Surowy `summary.json` z głównego przebiegu ma: 18
`completed_with_findings`, 51 `completed_without_findings`, 16 `timeout`,
6 `unsupported_profile`, 3 `tool_error`, 1 `input_error`, 1 `indeterminate`.
Dwa błędy parsera target-069 klasyfikowały się wtedy jako `input_error`
i `tool_error`; po poprawce ukierunkowany [smoke](../output/circom-security-parser-compile-smoke-20261203T115827Z/summary.json)
potwierdza `unsupported_profile` dla obu przy centralnej kompilacji.
Nie przepisano historycznego JSON. Po zastosowaniu tej samej semantyki do
96 zapisanych wyników rozkład wynosi 18 / 51 / 16 / **8** / **2** / **0** / 1
w podanej kolejności. Dodatnie sygnały Ecne w części przypadków są ogólnym
raportem niesolidności; nie należy ich automatycznie przypisywać
konkretnemu problemowi z audytu.

Nie zaobserwowano awarii z powodu RAM ani OOM. Brak sygnału przy 065, 069,
071, 073, 075, 077, 079, 081, 083 i 090 nie jest dowodem bezpieczeństwa:
część narzędzi nie rozumie składni lub pola, a część kończy timeoutem.
„Original” nie jest objęty oceną 96 komórek; osobny ukierunkowany
[smoke](../output/circom-security-original-smoke-20261203-final/summary.json)
potwierdza, że wspólny runner nadal wykonuje ten tryb (`processed=1`,
`errors=0`).

## Odtwarzanie

Komendy przygotowania, kontrolnego porównania, wszystkich 16 własnych oraz
oddzielnych trybów direct i original są w [README](../README.md).
Komparator: `python3 scripts/compare_circom_direct.py --help`;
audyt wejść: `python3 scripts/audit_circom_shared_sources.py --help`;
rozliczenie własnych: `python3 scripts/summarize_circom_own.py --help`.
Metadane obrazu, uruchomionego kodu, wersji narzędzi, limitów i ziarna
losowego zapisano obok każdego nowego przebiegu. `random_seed=null`
oznacza brak narzuconego wspólnego ziarna, nie ukryte ziarno stałe.
