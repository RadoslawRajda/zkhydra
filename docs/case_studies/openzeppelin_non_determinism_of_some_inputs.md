# ZKsync SSO — zakresy arytmetyczne przy odzyskiwaniu konta

## Ustalenie audytu

Moonsong Labs i Matter Labs opracowały obwody Circom służące do potwierdzania kontroli nad kontem dostawcy SSO, m.in. na potrzeby odzyskiwania dostępu do inteligentnego portfela. OpenZeppelin opisał niejednoznaczność części danych wejściowych i nadał ustaleniu ważność **Medium**. Skutki opisane w raporcie obejmują możliwość błędnych porównań długości pól JWT oraz uzyskania tej samej wewnętrznej reprezentacji z różnych wartości nonce. W audycie nie ustalono konkretnego scenariusza wykorzystania tych nieprawidłowości. [OpenZeppelin, *SSO Account Recovery Circuits Audit*, „System Overview” i „Non-Determinism of Some Inputs”](https://www.openzeppelin.com/news/sso-account-recovery-circuits-audit)

## Przyczyna i rodzina

Porównania długości zakładały zakres bitowy, którego obwód nie wymuszał. Pakowanie nonce do pojedynczego elementu ciała mogło przekraczać zakres tej reprezentacji. Te dwa mechanizmy uzasadniają rodzinę **D** w taksonomii badania (arytmetyka ciała i zakresy). Audyt osobno opisuje niejednoznaczność kodowania base64url współwystępującą w tym samym ustaleniu. Raport potwierdza poprawki w commicie `5d02de9`. [OpenZeppelin, „Non-Determinism of Some Inputs”](https://www.openzeppelin.com/news/sso-account-recovery-circuits-audit)

Data publicznego raportu — 15 maja 2025 r. Faktyczne wykorzystanie i kwota zagrożonych środków — `UNVERIFIED`. [OpenZeppelin, *SSO Account Recovery Circuits Audit*](https://www.openzeppelin.com/news/sso-account-recovery-circuits-audit)

## Wyniki narzędzi

Tryb `direct` udostępniał 44 bajty wyjścia instancji `ExtractNonce(1024, 44)`. Tryb `original` obejmował `JwtTxValidation(121, 17, 1024, 1024, 44, 31, 100, 31)` wraz z zależnościami (`full_project`). [Wejście direct](../../data/raw/output/circom-security-direct-20261206T013713Z/openzeppelin_non_determinism_of_some_inputs/direct/target.json) · [Wejście original](../../data/raw/output/circom-security-original-20261206T013713Z/openzeppelin_non_determinism_of_some_inputs/original/target.json)

Wyniki dotyczą wersji `vulnerable`. Tabela uwzględnia rozstrzygnięcie rozbieżności po niezależnej kontroli próby; wcześniejsze oceny pozostają w historii Git i [rejestrze rozbieżności](../../review/disagreement_resolution.csv). Zapis `unresolved` oznacza status przeglądu przy pustym polu decyzji. [Rejestr uruchomień](../../results/runs_final.csv) · [Dziennik ocen](../../review/adjudication_log.csv)

| Narzędzie | Tryb | Wynik surowy | Ocena detekcji | Zapis wykonania |
| --- | --- | --- | --- | --- |
| `circomspect` | `direct` | `no_report` | `unresolved` | [No issues found.](../../data/raw/output/circom-security-direct-20261206T013713Z/openzeppelin_non_determinism_of_some_inputs/direct/circomspect/raw.txt#L2) |
| `circomspect` | `original` | `reported` | `unresolved` | [CS0012](../../data/raw/output/circom-security-original-20261206T013713Z/openzeppelin_non_determinism_of_some_inputs/original/circomspect/raw.txt#L3) i `CS0004` |
| `circom_civer` | `direct` | `tool_failure` | `tool_failure` | [Timed out](../../data/raw/output/circom-security-direct-20261206T013713Z/openzeppelin_non_determinism_of_some_inputs/direct/circom_civer/raw.txt#L1) — limit czasu |
| `circom_civer` | `original` | `tool_failure` | `tool_failure` | [P1003](../../data/raw/output/circom-security-original-20261206T013713Z/openzeppelin_non_determinism_of_some_inputs/original/circom_civer/raw.txt#L4) — kompilator CIVER 2.1.6 odrzucił pragma 2.2.0 |
| `conscs` | `direct` | `tool_failure` | `tool_failure` | [Timed out](../../data/raw/output/circom-security-direct-20261206T013713Z/openzeppelin_non_determinism_of_some_inputs/direct/conscs/raw.txt#L1) — limit czasu |
| `conscs` | `original` | `tool_failure` | `tool_failure` | [Timed out](../../data/raw/output/circom-security-original-20261206T013713Z/openzeppelin_non_determinism_of_some_inputs/original/conscs/raw.txt#L1) — limit czasu |
| `ecneproject` | `direct` | `no_report` | `out_of_scope_by_design` | [sound constraints (No trusted functions needed!)](../../data/raw/output/circom-security-direct-20261206T013713Z/openzeppelin_non_determinism_of_some_inputs/direct/ecneproject/raw.txt#L545447) |
| `ecneproject` | `original` | `tool_failure` | `tool_failure` | [Timed out](../../data/raw/output/circom-security-original-20261206T013713Z/openzeppelin_non_determinism_of_some_inputs/original/ecneproject/raw.txt#L1) — limit czasu |
| `picus` | `direct` | `no_report` | `out_of_scope_by_design` | [The circuit is properly constrained](../../data/raw/output/circom-security-direct-20261206T013713Z/openzeppelin_non_determinism_of_some_inputs/direct/picus/raw.txt#L2) |
| `picus` | `original` | `tool_failure` | `tool_failure` | [Timed out](../../data/raw/output/circom-security-original-20261206T013713Z/openzeppelin_non_determinism_of_some_inputs/original/picus/raw.txt#L1) — limit czasu |
| `zkfuzz` | `direct` | `tool_failure` | `tool_failure` | [Timed out](../../data/raw/output/circom-security-direct-20261206T013713Z/openzeppelin_non_determinism_of_some_inputs/direct/zkfuzz/raw.txt#L1) — limit czasu |
| `zkfuzz` | `original` | `tool_failure` | `tool_failure` | [Timed out](../../data/raw/output/circom-security-original-20261206T013713Z/openzeppelin_non_determinism_of_some_inputs/original/zkfuzz/raw.txt#L1) — limit czasu |

## Interpretacja

Obydwa komunikaty Circomspect w trybie `original` można zlokalizować. `CS0012` dotyczy liczby parametrów szablonu `JwtTxValidation` (wiersz 38), a `CS0004` dotyczy obliczenia stałej określającej maksymalną długość po dekodowaniu (wiersz 73). Żaden nie wskazuje warunku zakresu dla długości przekazanej do porównania ani ograniczenia przy pakowaniu nonce. Wspólny plik źródłowy i ostrzeżenie o arytmetyce nie uzasadniają przypisania nawet na progu `TP_loose`.

Po niezależnej kontroli zakres statycznej analizy Circomspect pozostaje `unresolved`: `ExtractNonce` przekazuje `nonceLength` do `RevealSubstring`, gdzie długość trafia do porównania `LessThan` wskazanego przez OpenZeppelin. To potwierdza osiągalność jednego z mechanizmów ustalenia, ale sam pusty raport nie dowodzi, że reguła lintująca sprawdziła porównanie w zaimportowanym pliku. EcneProject i Picus oceniają jednoznaczność wyjścia przy **ustalonych** wejściach. Audytowane błędne interpretacje długości i zbieżność reprezentacji **różnych** wejść nie naruszają tej własności, dlatego obie decyzje są `out_of_scope_by_design`. [Przekazanie długości w badanej rewizji](https://github.com/Moonsong-Labs/zksync-social-login-circuit/blob/27cda6e74492fbad4aa3ca37ff5084ed391b534b/utils/fields.circom#L36) · [Porównanie wskazane w audycie](https://github.com/zkemail/zk-email-verify/blob/26d2632bb95d9419b0eebc71018c02313f7f41ce/packages/circuits/helpers/reveal-substring.circom#L27)

Detektor dla tej postaci rodziny D musiałby powiązać zakresy sygnałów z szerokością bitową komparatora oraz sprawdzić, czy dopuszczone wartości pakowane do elementu ciała mają jednoznaczną zamierzoną reprezentację. Żaden raport nie osiągnął progu `TP_strict` ani `TP_loose`. [Własności narzędzi](../03_tool_properties.md) · [Zamrożone hipotezy](../../hypotheses/hypotheses.yaml) · [Kryteria przypisania](../04_detection_criteria.md)
