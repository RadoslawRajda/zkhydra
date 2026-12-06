# Audyt repozytorium — etap 0

Stan źródłowy: `feat/blockchain-corpus` / `2c632bd2075f5da0add93a98044295eadf9816ee`. Zakres: wyłącznie inwentarz i identyfikacja dowodów; bez wyników według klas podatności. Źródłem tabeli jest `corpora/circom-security/manifest.toml`. Nazwa przypadku jest identyfikatorem przypadku; `target-NNN` identyfikuje parę przypadek–tryb, nie podatność. Projekt podano jako ścieżkę właściciel/repozytorium z pola `repo`.

Manifest zawiera 46 przypadków Circom, 46 zadeklarowanych wejść direct i 45 wejść original; dla SignFp original ma pole `unavailable`, bez target ID. Jest 30 direct z prefiksem `zkbugs:` i 16 z innymi prefiksami: to obserwacja o wskazaniu źródeł, nie niezależny dowód autorstwa. Wszystkie wiersze mają wskazanie rewizji źródła deklarowanego przypadku (`commit`) i raportu; status tej rewizji nie został niezależnie zweryfikowany; brak osobnego pola poprawionej wersji. Dostępność poprawki dla każdego przypadku pozostaje **UNVERIFIED**: brak pola nie dowodzi, że poprawka nie istnieje. Także fizyczna dostępność wszystkich zewnętrznych źródeł i kompilowalność pozostają UNVERIFIED. Direct/original w tabeli oznacza deklarację w manifeście, nie udane wykonanie. Original może być lokalnym wrapperem, a nie pełnym niezmienionym projektem; szczegóły w `entrypoint` i `include` manifestu. AC-03 i AC-02 mają identyczne entrypointy direct i original; original nie oznacza poprawionej wersji.

| Identyfikator przypadku | DSL | Projekt | Direct | Original | Poprawka dostępna? |
|---|---|---|---|---|---|
| `veridise_creditnoteproofs_can_be_stolen` | Circom | `Arianee/arianee-sdk` | `target-001` | `target-002` | UNVERIFIED |
| `openzeppelin_non_determinism_of_some_inputs` | Circom | `Moonsong-Labs/zksync-social-login-circuit` | `target-003` | `target-004` | UNVERIFIED |
| `veridise_missing_range_checks_on_comparison_circuits` | Circom | `Unirep/Unirep` | `target-005` | `target-006` | UNVERIFIED |
| `koukyosyumei_unconstrained_base64_decoded_len` | Circom | `aptos-labs/keyless-zk-proofs` | `target-007` | `target-008` | UNVERIFIED |
| `koukyosyumei_clamp_comparator_overflow` | Circom | `inference-labs-inc/subnet-2-circom` | `target-009` | `target-010` | UNVERIFIED |
| `koukyosyumei_subtract_unconstrained_multiplier` | Circom | `inference-labs-inc/subnet-2-circom` | `target-011` | `target-012` | UNVERIFIED |
| `veridise_babyjubjub_suborder_constraints_not_applied_correctly` | Circom | `pantherfoundation/panther-core` | `target-013` | `target-014` | UNVERIFIED |
| `veridise_blacklist_states_not_representable_in_field` | Circom | `pantherfoundation/panther-core` | `target-015` | `target-016` | UNVERIFIED |
| `veridise_bypassing_internal_transfer_limits_via_swaps` | Circom | `pantherfoundation/panther-core` | `target-017` | `target-018` | UNVERIFIED |
| `veridise_fortxreward_abstracted_away_in_reward_calc` | Circom | `pantherfoundation/panther-core` | `target-019` | `target-020` | UNVERIFIED |
| `veridise_kyt_signature_verification_fails_nonzero_hash` | Circom | `pantherfoundation/panther-core` | `target-021` | `target-022` | UNVERIFIED |
| `veridise_nullifier_verification_can_be_disabled` | Circom | `pantherfoundation/panther-core` | `target-023` | `target-024` | UNVERIFIED |
| `veridise_unsafe_num2bits_254_blacklist_leaf` | Circom | `pantherfoundation/panther-core` | `target-025` | `target-026` | UNVERIFIED |
| `veridise_zaccount_renewal_kyc_expiry_not_validated` | Circom | `pantherfoundation/panther-core` | `target-027` | `target-028` | UNVERIFIED |
| `veridise_zone_id_inclusion_prover_bypass` | Circom | `pantherfoundation/panther-core` | `target-029` | `target-030` | UNVERIFIED |
| `veridise_zone_limits_bypass_zswapv1` | Circom | `pantherfoundation/panther-core` | `target-031` | `target-032` | UNVERIFIED |
| `koukyosyumei_under_constrained_date_encoder` | Circom | `rarimo/passport-zk-circuits` | `target-033` | `target-034` | UNVERIFIED |
| `zksecurity_missing_boolean_constraints_in_the_merkle_tree_path_leads_to_an_attacker_being_able_to_craft_a_fake_merkle_proof_for_an_arbitrary_leaf` | Circom | `selfxyz/self` | `target-035` | `target-036` | UNVERIFIED |
| `veridise_no_zero_value_validation` | Circom | `semaphore-protocol/semaphore` | `target-037` | `target-038` | UNVERIFIED |
| `trailofbits_incorrect_handling_of_point_doubling_can_allow_signature_forgery` | Circom | `succinctlabs/telepathy-circuits` | `target-039` | `target-040` | UNVERIFIED |
| `trailofbits_prover_can_lock_user_funds_by_including_ill-formed_bigints_in_public_key_commitment` | Circom | `succinctlabs/telepathy-circuits` | `target-041` | `target-042` | UNVERIFIED |
| `veridise_arrayxor_is_under_constrained` | Circom | `succinctlabs/telepathy-circuits` | `target-043` | `target-044` | UNVERIFIED |
| `veridise_zero_padding_for_sha256_in_ExpandMessageXMD_is_vulnerable_to_an_overflow` | Circom | `succinctlabs/telepathy-circuits` | `target-045` | `target-046` | UNVERIFIED |
| `veridise_incorrect_initialization_in_membership_circuits` | Circom | `tangle-network/protocol-solidity` | `target-047` | `target-048` | UNVERIFIED |
| `matterlabs_emailauth_fails_with_overlapping_invitation_code_regex` | Circom | `zkemail/ether-email-auth` | `target-049` | `target-050` | UNVERIFIED |
| `matterlabs_underconstrained_fpmul_circuit` | Circom | `zkemail/zk-email-verify` | `target-051` | `target-052` | UNVERIFIED |
| `matterlabs_email_spoofing_via_manipulated_from_header` | Circom | `zkemail/zk-regex` | `target-053` | `target-054` | UNVERIFIED |
| `matterlabs_fromaddrregex_allows_email_address_spoofing` | Circom | `zkemail/zk-regex` | `target-055` | `target-056` | UNVERIFIED |
| `leastauthority_Circuit_Does_Not_Check_the_ERC_20_Sum_Correctly_` | Circom | `zkopru-network/zkopru` | `target-057` | `target-058` | UNVERIFIED |
| `leastauthority_previously_correct_ownership_proof_disabled_via_code_changes` | Circom | `zkopru-network/zkopru` | `target-059` | `target-060` | UNVERIFIED |
| `oxor-C-01-isnum2bits-witness-malleability` | Circom | `ProofOfInnocence/privacy-pools-v1` | `target-061` | `target-062` | UNVERIFIED |
| `oxor-M-01-deposit-threshold-mismatch` | Circom | `ProofOfInnocence/privacy-pools-v1` | `target-063` | `target-064` | UNVERIFIED |
| `zellic-dkim-nine-digit-timestamp` | Circom | `zkemail/ether-email-auth` | `target-065` | `target-066` | UNVERIFIED |
| `least-authority-issue-d-quadratic-residue-zero` | Circom | `TaceoLabs/oprf-service` | `target-067` | `target-068` | UNVERIFIED |
| `least-authority-issue-c-babyjubjub-two-torsion` | Circom | `TaceoLabs/oprf-service` | `target-069` | `target-070` | UNVERIFIED |
| `hexens-ETRP-16-missing-curve-validation` | Circom | `ava-labs/EncryptedERC` | `target-071` | `target-072` | UNVERIFIED |
| `sealed-swap-zero-secret` | Circom | `gloamtrade/gloam` | `target-073` | `target-074` | UNVERIFIED |
| `sealed-swap-rate-floor-range` | Circom | `gloamtrade/gloam` | `target-075` | `target-076` | UNVERIFIED |
| `non-membership-adjacency` | Circom | `ZKELLA-org/zkella` | `target-077` | `target-078` | UNVERIFIED |
| `note-owner-nullifier-binding` | Circom | `ZKELLA-org/zkella` | `target-079` | `target-080` | UNVERIFIED |
| `AC-03-byte-selector-out-of-range` | Circom | `punkadillo/anoncitizen` | `target-081` | `target-082` | UNVERIFIED |
| `AC-02-photo-hasher-length` | Circom | `punkadillo/anoncitizen` | `target-083` | `target-084` | UNVERIFIED |
| `SignFp-nonunique-sign` | Circom | `0xPolygonHermez/stark-recurser` | `target-085` | niedostępny | UNVERIFIED |
| `assert-only-address-equality` | Circom | `nikoumba/zk_whitelist` | `target-086` | `target-087` | UNVERIFIED |
| `Coda-LessThanPower-output-binding` | Circom | `Electron-Labs/ed25519-circom` | `target-088` | `target-089` | UNVERIFIED |
| `issue-7-association-comparator-range` | Circom | `EkuboProtocol/privacy-pools` | `target-090` | `target-091` | UNVERIFIED |


## Uruchamianie i konfiguracja

`README.md` opisuje przygotowanie `./scripts/prepare_circom_corpus.sh`, budowę lokalnego obrazu Compose i `uv run python -m zkhydra.main corpus --tools all --jobs 2 --timeout 600 --log-file --output ...`; dla original dodaje `--corpus-mode original`. Osobne polecenie `zkbugs --dataset ... --zkbugs-mode direct|original|both` obsługuje zewnętrzny checkout zkbugs; semantyka jego original nie musi być identyczna z manifestem korpusu. `config.toml` wymienia sześć narzędzi Circom: circomspect, circom_civer, conscS, EcneProject, Picus i zkFuzz; CLI i zapisy używają nazw `circomspect`, `circom_civer`, `conscs`, `ecneproject`, `picus`, `zkfuzz`. Piny submodułów opisuje `.gitmodules` i gitlinki; wersje środowiska zależą także od obrazu. Przygotowanie źródeł zewnętrznych może wymagać sieci; nie wykonano przygotowania ani benchmarku.

## Wybrane pełne przebiegi i zachowanie danych

Kanoniczne dane wejściowe to `output/circom-security-direct-20261206T013713Z` i `output/circom-security-original-20261206T013713Z` w pierwotnym checkout. Oba `summary.json` podają git `2c632bd2075f5da0add93a98044295eadf9816ee`, SHA-256 manifestu `21092785b36fa7c320a46b459379891e2e633b8300c0203860488a5c99441e6d`, obraz `sha256:2a439a6a810a6ee01726ae10410cf96b97bfc79e8250b00d055a9d4fd9b3cd79`, 2 jobs i timeout 600 s. Direct ma 46/46 processed i 276 plików tool_output; original 45/45 processed, 258 tool_output i 12 jednostek narzędziowych rozliczonych przez zapisany w `target.json` błąd lub timeout kompilacji, który przerwał dalsze wywołanie. To pełne rozliczenie 270 jednostek original, nie 270 udanych analiz ani 12 brakujących jednostek. Ponowne uruchamianie tych 12 nie jest potrzebne do uzupełnienia zakresu. `processed` i `errors: 0` nie dowodzą sukcesu narzędzi ani braku podatności.

Zakres 45 original to 39 `full_project` (domknięcie zależności upstream od entrypointu, nie dosłownie całe repozytorium) oraz 6 `local_wrapper`. SignFp pozostaje niedostępny w original: manifest wskazuje brak specyficznego ZisK AIROUT/PilOut i wygenerowanego obwodu weryfikatora. Original nie oznacza poprawionej wersji; dostępność i zgodność poprawek nadal wymagają osobnego sprawdzenia.

Migawka surowych danych w worktree normalizacji `data/raw` obejmuje klon APFS katalogu output (~71 GB), 11 konfiguracji zkhydra, 140 roboczych i 139 przypiętych konfiguracji zkbugs oraz dokumenty audytu. `SHA256SUMS` obejmuje 5059 plików; migawkę ustawiono tylko do odczytu. Identyczną lokalną kopię zapisano w `data/raw/` głównego checkoutu, żeby przetrwała usunięcie worktree z `/private/tmp`; nie jest to kopia poza komputerem. Szczegóły środowiska i ograniczenia: `docs/05_environment.md`.

## Wcześniejsze kandydaty i historia (tylko odczyt)

Wcześniej wskazano katalogi `output/circom-security-direct` i `output/circom-security-original` pod `/Users/radoslawrajda/Documents/Repos/zkhydra/`; zachowano tę historię, lecz kanoniczne są pełne przebiegi wskazane powyżej. Pozostałe przebiegi poniżej są kandydatami uzupełniającymi. Pliki PDF `output/report.{direct,original,both}.pdf` są śledzone w bazie; pochodzenie ich zawartości w tym audycie jest UNVERIFIED. W lokalnym output istnieją m.in.:

- `circom-security-direct/summary.json`: 46 celów direct, 46 zapisanych jako processed; istnieje 276 plików `tool_output.json` (46 × 6). W summary brak `git_head` i wersji środowiska. `processed` nie oznacza sukcesu każdego narzędzia. `circom-security-original/` zawiera 14 katalogów przypadków, w tym 13 z łącznie 67 plikami `tool_output.json`, oraz 9 plików `target.json`; brak `summary.json`. Główny `zkhydra.log` zapisuje rozdzielenie 45 jednostek i urywa się po `[9/45]`: jest to przerwany przebieg, nie pełne 45 × 6. W osobnych katalogach są również smoke tests original.
- `circom-security-controlled-20261203T001518Z/corpus/summary.json`: 30 celów direct; `run.txt` wskazuje git `13428359693504aedd59cdf03ffc27f04bfc4314`, obraz i późniejsze wersje postprocessora. Są też `zkbugs/`, powtórzenia i inne wersje przetworzenia. Lista narzędzi w metadanych i indywidualne `raw.txt`/`tool_output.json` potwierdzają zapisy wywołań wszystkich sześciu narzędzi; nie oznacza to udanego zakończenia wszystkich komórek.
- `circom-security-own-direct-20261203T091839Z/summary.json`: 16 celów direct, git `8ca5215ac24f527ec5322046314c9289c24d9b49`, ta sama lista sześciu narzędzi w metadanych. To osobny przebieg, nie automatycznie spójny z powyższym.
- Istnieją też `circom-security-comparison-new/`, katalogi controlled/repeat/smoke, `zkbugs-run/` oraz `circom-v1-final-smoke-2c632bd/`; ich zakres, kompletność i przydatność wymagają wyboru i weryfikacji. Nie użyto ich zagregowanych wyników.

W przebiegu controlled zapisano m.in. timeout 600 s, 2 jobs, kompilator Circom 2.2.3, zkFuzz 2.2.1, brak numeru wersji Circomspect i niezapisane ziarno losowe. W przykładzie pierwszego celu `circom_civer` kończy się `unsupported_profile` z powodu różnicy wymaganego pragma 2.1.8 i kompilatora 2.1.6. To przykład przeszkody, nie wniosek o częstości. Lokalny `summary.json` może zawierać ścieżki kontenera `/zkhydra/...`, które trzeba powiązać z plikami hosta.

Format corpus: `summary.json`, `<case>/<mode>/target.json`, `run.log`, `<tool>/raw.txt`, `tool_output.json` oraz, gdy dostępne, `parsed.json` i `results.json`; `scratch/` zawiera m.in. log kompilacji i artefakty R1CS/SYM. Format zkbugs według README dodaje `ground_truth.json` i `evaluation.json`, przy czym część ocen wymaga ręcznego rozstrzygnięcia. Brak pliku wynikowego nie musi oznaczać braku wykrycia. Nie potwierdzono kompletności wersji narzędzi, czasów i ścieżek dla każdej komórki.

## Granice audytu

Nie klasyfikowano podatności ani nie oglądano statystyk według klas. Nie zweryfikowano poprawek, równoważności źródeł ani sukcesu poszczególnych analiz. Rozliczenie jednostek i wybór przebiegów opisano powyżej; niektóre wersje pozostają nieznane; różnicę wersji Z3 wyjaśnia PATH opisany w `docs/05_environment.md`. W chwili audytu fazy 0 nie uruchomiono narzędzi ani normalizacji. Następnie wykonano normalizację fazy 1; jej schemat opisuje `docs/01_data_schema.md`. Bieżące decyzje i nierozstrzygnięte ograniczenia opisują `docs/DECISIONS.md` i `OPEN_QUESTIONS.md`.
