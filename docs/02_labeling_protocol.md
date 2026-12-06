# Protokół niezależnego etykietowania

## Cel i kolejność

Wypełnij samodzielnie `labels/human_labels.csv`, kopiując `labels/human_labels.template.csv`. Szablon zawiera identyfikatory przypadków oraz, jeśli manifest je podaje, odnośniki do raportów. Nie zawiera propozycji etykiet.

Etykietowanie ma być niezależne od etykiet agentów. Do czasu zapisania i zgłoszenia ukończonego `labels/human_labels.csv` nie otwieraj ani nie przeglądaj `labels/agent_labels.csv` ani `results/`. Najpierw zapisz własną klasyfikację; dopiero potem można porównać ją z etykietami agentów.

## Pola do uzupełnienia

- `layer`: warstwa z taksonomii SoK: `Circuit`, `Frontend`, `Backend` albo `Integration`.
- `sok_category`: dokładną nazwę kategorii SoK z `taxonomy/sok_taxonomy.yaml` (np. `Under-Constrained`). Opcjonalny identyfikator V1–V12 możesz podać w `label_rationale`. Wybierz kategorię na podstawie niezależnie zbadanych dowodów.
- `family`: rodzina z `taxonomy/families.yaml`, czyli `A`–`F`. Rodziny są roboczym schematem analitycznym i mogą się nakładać. Nie przypisuj rodziny wyłącznie na podstawie mapowania kandydatów w YAML.
- `impact`: krótki opis konsekwencji dla bezpieczeństwa lub poprawności, uzasadniony dowodami.
- `label_rationale`: zwięzłe uzasadnienie wyboru warstwy, kategorii i rodziny; wskaż mechanizm oraz związek z dowodami.
- `evidence_refs`: odnośniki do konkretnych fragmentów niezależnych źródeł, np. raportu, pliku/wiersza lub commita. Rozdziel kilka odnośników średnikiem.

`report_url` jest informacją pomocniczą przeniesioną z manifestu. Sam odnośnik ani tytuł przypadku nie stanowią wystarczającego dowodu na etykietę.

## Niepewność i dowody

Jeśli nie da się wiarygodnie ustalić etykiety, wpisz `UNVERIFIED` w odpowiednim polu klasyfikacji i wyjaśnij ograniczenie w `label_rationale`. Nie zgaduj. Zapisz niepewność, brak dostępu lub konflikt źródeł w uzasadnieniu; jeśli potrzebujesz osobnych notatek, dodaj kolumnę `notes` do kopii `human_labels.csv` i pozostaw szablon bez zmian.

Używaj wyłącznie dowodów dotyczących samego przypadku i jego mechanizmu. Nie korzystaj z wyników narzędzi ani z ich podsumowań do wyprowadzania etykiet. Nie wyliczaj agregatów klas ani nie dopisuj zbiorczych udziałów/liczebności do pliku z etykietami.

## Zapis

Zachowaj jeden wiersz na każdy `case_id` z szablonu. Wypełnij etykiety w `labels/human_labels.csv`; nie zmieniaj identyfikatorów przypadków. Przed zgłoszeniem ukończenia sprawdź, czy każda decyzja ma uzasadnienie i odnośniki do dowodów albo jawne `UNVERIFIED`.
