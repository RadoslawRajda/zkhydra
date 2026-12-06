# Protokół niezależnego etykietowania

## Cel i kolejność

Wypełnij samodzielnie `labels/human_labels.csv`, kopiując `labels/human_labels.template.csv`. Szablon zawiera wyłącznie identyfikatory przypadków i puste pola etykiet. Nie zawiera odnośników ani propozycji etykiet.

Etykietowanie ma być niezależne od etykiet agentów. Do czasu zapisania i zgłoszenia ukończonego `labels/human_labels.csv` nie otwieraj ani nie przeglądaj `labels/agent_labels.csv` ani `results/`. Najpierw zapisz własną klasyfikację; dopiero potem można porównać ją z etykietami agentów.

## Pola do uzupełnienia

- `layer`: warstwa z taksonomii SoK: `Circuit`, `Frontend`, `Backend` albo `Integration`.
- `sok_category`: dokładną nazwę kategorii SoK z `taxonomy/sok_taxonomy.yaml` (np. `Under-Constrained`). Opcjonalny identyfikator V1–V12 możesz podać w `label_rationale`. Wybierz kategorię na podstawie niezależnie zbadanych dowodów.
- `family`: rodzina z `taxonomy/families.yaml`, czyli `A`–`F`. Rodziny są roboczym schematem analitycznym i mogą się nakładać. Nie przypisuj rodziny wyłącznie na podstawie mapowania kandydatów w YAML.
- `impact`: krótki opis konsekwencji dla bezpieczeństwa lub poprawności, uzasadniony dowodami.
- `label_rationale`: zwięzłe uzasadnienie wyboru warstwy, kategorii i rodziny; wskaż mechanizm oraz związek z dowodami.
- `evidence_refs`: odnośniki do konkretnych fragmentów niezależnych źródeł, np. raportu audytowego, zgłoszenia/issue, pliku/wiersza kodu lub commita. Rozdziel kilka odnośników średnikiem.

## Niepewność i dowody

Jeśli nie da się wiarygodnie ustalić etykiety, wpisz `UNVERIFIED` w odpowiednim polu klasyfikacji i wyjaśnij ograniczenie w `label_rationale`. Nie zgaduj. Zapisz niepewność, brak dostępu lub konflikt źródeł w uzasadnieniu; jeśli potrzebujesz osobnych notatek, dodaj kolumnę `notes` do kopii `human_labels.csv` i pozostaw szablon bez zmian.

Opieraj etykiety na pierwotnych raportach audytowych, zgłoszeniach/issue i kodzie źródłowym dotyczącym przypadku oraz jego mechanizmu. Manifest może linkować do metadanych technicznych; nie otwieraj plików `zkbugs_config.json` ani per-bug README zawierających metadane wykonania. Nie otwieraj ani nie wykorzystuj wyników narzędzi, ich surowych wyjść ani podsumowań do wyprowadzania etykiet. Jeśli źródło jest niedostępne bez naruszenia tej zasady, oznacz odpowiednie pole `UNVERIFIED` i zanotuj powód. Nie wyliczaj agregatów klas ani nie dopisuj zbiorczych udziałów/liczebności do pliku z etykietami.

## Zapis

Zachowaj jeden wiersz na każdy `case_id` z szablonu. Wypełnij etykiety w `labels/human_labels.csv`; nie zmieniaj identyfikatorów przypadków. Przed zgłoszeniem ukończenia sprawdź, czy każda decyzja ma uzasadnienie i odnośniki do dowodów albo jawne `UNVERIFIED`.
