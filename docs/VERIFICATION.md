# Niezależna weryfikacja analizy

## Zakres i stan dowodów

Weryfikacja dotyczy gałęzi `thesis/detection-gap-analysis`, surowej migawki udostępnionej tylko do odczytu pod `/Users/radoslawrajda/Documents/Repos/zkhydra/data/raw` oraz zapisanych w repozytorium decyzji oceniających. Surowe bajty nie są częścią Git. Weryfikator nie zmieniał etykiet, hipotez, ocen detekcji ani surowych wyników.

## Kontrole zakończone

| Kontrola | Niezależny wynik | Ograniczenie |
| --- | --- | --- |
| Prerejestracja | `hypotheses-frozen` jest przodkiem gałęzi; `hypotheses/hypotheses.yaml` jest bajtowo identyczny z wersją tagu; `sh scripts/check_prereg.sh` przechodzi. W chwili tagu katalog `results/` zawierał wyłącznie `runs.csv`, a `reports/` trzy jawnie dopuszczone wcześniejsze pliki. | Dowód Git nie może wykazać, że nikt nie obejrzał agregatów poza repozytorium. |
| Migawka surowa | Niezależny odczyt `SHA256SUMS` potwierdził hash `f44b87ab72774f3233b0dd9f27375196208c6a141fee87ec85760afb23877f16` oraz każdy z 5059 wpisów, łącznie 75 550 880 450 bajtów. `git ls-files data/raw` zwraca zero plików. | Jest to jedna lokalna migawka; brak odrębnej kopii archiwalnej poza tym komputerem. |
| Rejestr uruchomień | Niezależne parsowanie `results/runs_final.csv` wykazało 1104 unikatowe klucze `(case_id, tool, mode, version)` i SHA-256 `534a8277eee9fb49f3e29e5ad12473c8c69f976a4d9f95a5027f8a2669538d4a`. `finalize_detection_review.py --check` zweryfikował wszystkie 331 ocen wobec natywnych zapisów. | Ocena semantyczna pozostaje osądem agentów; skrypt sprawdza dowody i spójność, a nie automatycznie rozstrzyga wadę. |
| Ślepe etykiety | Oddzielne, rzadkie worktree dwóch końcowych oceniających i autora hipotez nie miały fizycznie zmaterializowanych katalogów `results/` ani `output/`. Niezależnie przeliczone punktowe κ dla 46 przypadków: rodzina 0,855164, kategoria SoK 0,964230, warstwa 1,000000; dla 29 obustronnie klasyfikowalnych: 0,759136, 0,903333 i 1,000000. | Wspólny magazyn obiektów Git nadal umożliwia celowe pobranie starszych plików wynikowych komendą Git. Izolacja worktree ograniczała widoczność zmaterializowanych plików, lecz nie była granicą bezpieczeństwa. Incydenty wcześniejszych prób są zachowane w `docs/DEVIATIONS.md`. |
| Niezależna ćwiartka ocen | Commit `bcaadb0` zapieczętował 83 klucze przed ocenami z `7195224`; bazowy commit tej gałęzi nie zawierał `review/adjudication_log.csv` ani `results/runs_final.csv`. Przed uzgodnieniem 72/83 ocen było zgodnych (κ = 0,747720). Dla 11 różnic `review/disagreement_resolution.csv` zachowuje obie oceny i końcową decyzję; wszystkie lokalne wskaźniki dowodowe istnieją. | Zgodność agent–agent na skorelowanych komórkach nie jest zgodnością z niezależnym recenzentem ludzkim. |

## Kontrole końcowe do wykonania po scaleniu raportu

- W czystym checkoutcie uruchomić `make all RAW_SOURCE=/Users/radoslawrajda/Documents/Repos/zkhydra/data/raw` i porównać wszystkie wygenerowane wyniki z commitami.
- Przeliczyć każdy numer w `REPORT.md` z CSV/JSON i sprawdzić, czy każde twierdzenie o wykryciu prowadzi do `review/adjudication_log.csv` oraz natywnego pliku w migawce.
- Uruchomić pełne testy na Pythonie 3.12, testy analizy, sprawdzarkę 48 odwołań w studiach przypadku oraz weryfikację poprawionej reguły ignorowania linku `data/raw` i sformułowania o ocenie agentów w README.
- Potwierdzić, że tabele P1–P8 i scenariusz SoK odpowiadają ostatecznemu hash `runs_final.csv`, a status `analysis-final` wskazuje dokładnie zweryfikowany commit.
