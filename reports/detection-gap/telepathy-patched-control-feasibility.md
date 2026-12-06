# Wykonalność kontroli poprawionej wersji Telepathy

Decyzja: **not_run** dla obu przypadków i obu widoków direct/original. Nie przedstawiono wyniku narzędzia ani ustalenia dotyczącego poprawionej wersji. Wiarygodna para wykorzystująca ten sam harness nie jest dostępna bez przeprojektowania i przeglądu kontroli. Ocena opiera się na lokalnie buforowanych obiektach Git, bez pobierania przez sieć. Wersja bazowa: zkhydra `0e2558224c3d7e861a93556e6093a76f118e730b`; izolowana gałąź `research/phase1-patched-control-probe`.

Manifest i przypięte konfiguracje zkbugs wskazują dla obu przypadków podatną rewizję `9c84fb0f38531718296d9b611f8bd6107f61a9b8` oraz zgłoszoną poprawkę `b0c839cef30c3c25ef41d1ad3000081784766934`. Oba obiekty są dostępne lokalnie w osobnych czystych kopiach roboczych: `.local-corpus-backup-20261201/cache/blockchain-sources/external/telepathy-circuits-cb0059` oraz pod tą samą ścieżką z przyrostkiem `-fixed`. Porównano źródła z obu czystych drzew; te osobne płytkie repozytoria nie pozwalają bezpośrednio porównać obu obiektów jednym poleceniem `git diff`.

- ArrayXOR direct: przypięty wrapper zkbugs `dataset/circom/succinctlabs/telepathy-circuits/veridise_arrayxor_is_under_constrained/circuit.circom` tworzy instancję `ArrayXOR(4)`. Poprawka usuwa ten szablon i zastępuje go `ByteArrayXOR`, z ograniczeniami zakresu bajtów i inną implementacją. Aby kompilacja była możliwa, wrapper trzeba zmienić, więc harness nie byłby identyczny.
- Zero padding direct: przypięty wrapper `dataset/circom/succinctlabs/telepathy-circuits/veridise_zero_padding_for_sha256_in_ExpandMessageXMD_is_vulnerable_to_an_overflow/circuit.circom` tworzy instancję `I2OSP(64)`. Poprawka dodaje `assert(l < 31)` do `I2OSP` i zastępuje produkcyjne użycie `I2OSP(64)` do wypełnienia zerami w `ExpandMessageXMD` bezpośrednio wpisanymi zerami. Poprawiony szablon celowo odrzuca oryginalny wrapper; zastąpienie go inną długością lub szablonem zmienia badaną instancję.
- Widok original: oba przypadki używają `circuits/step.circom`. Rewizje różnią się w 15 plikach w katalogu `circuits` (209 dodanych i 68 usuniętych linii); sam `step.circom` zmienia interfejs wejściowy z `pubkeys` na `pubkeysX` i `pubkeysY`. Porównanie całych rewizji obejmowałoby więc także niepowiązany kod i interfejs, przez co nie pozwala wyizolować żadnej z poprawek. Nie przedstawiono porównania poprawionej wersji z tym samym harness.

Oba wrappery direct dołączają z circomlib pliki `bitify.circom` i `binsum.circom`, z Telepathy `constants.circom`, z pairing pliki `bigint_func.circom`, `bigint.circom`, `field_elements_func.circom`, `fp.circom` oraz `hash_to_field.circom`; ostatni z nich dołącza `sha256.circom`. Oryginalny punkt wejścia bezpośrednio dołącza `inputs.circom`, `bls.circom`, `constants.circom`, `poseidon.circom`, `ssz.circom` i `sync_committee.circom`. Flagi manifestu to `--O0 --r1cs --wasm --sym`, a profil zgodności źródeł to `zkbugs_telepathy_circom2`. Nie zmieniono wrappera, flag, parsera ani istniejących surowych wyników.

SHA-256 zawartości obiektów blob Git:

| Rewizja | Ścieżka | SHA-256 |
| --- | --- | --- |
| podatna | `circuits/hash_to_field.circom` | `41ea7ea1e5a4d0d34915091a38d02b5d79dd7b26673cb52fbd207269bac050e7` |
| poprawiona | `circuits/hash_to_field.circom` | `5edb2cdf74779ca5ec1fa763d3c2c8e6e4d8260a41b8ac77311e0f36ecfd9a87` |
| podatna | `circuits/step.circom` | `912b4005720288178b4b85138f98ebb15d9f9f2c123b901a88a06a636a80ffa7` |
| poprawiona | `circuits/step.circom` | `3ed64806db389d9df59b211e93f954d32bf41f173941c8431746770a30782dff` |

Przyszła kontrola wymagałaby wcześniej określonego i poddanego przeglądowi mapowania zmienionych interfejsów, dopasowanego harness dla wersji podatnej i poprawionej w kontekście produkcyjnym oraz pełnej informacji o pochodzeniu zależności i kompilatora. Przed opracowaniem takiego projektu nie da się wiarygodnie oszacować czasu wykonania; nie uruchomiono benchmarku.
