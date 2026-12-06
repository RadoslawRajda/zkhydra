# Odstępstwa i incydenty ślepej oceny

## Odrzucone próby etykietowania i dokumentacji narzędzi

- **Pierwsza próba ratera A:** ogólne wyszukiwanie oficjalnego audytu pokazało nieproszone streszczenie oceny zkbugs z identyfikatorami, klasami lub stanami wyników narzędzi. Strony oceny nie otwarto; robocze etykiety usunięto i nie wykorzystano.
- **Pierwsza próba ratera B:** podgląd wyszukiwania pokazał wzmiankę o zagregowanej detekcji oraz odsyłacz do oceny narzędzi zkbugs. Strony nie otwarto, pliku etykiet ani commita nie utworzono. Próbę odrzucono.
- **Agent dokumentujący narzędzia:** zbyt szeroki odczyt lokalny ujawnił nazwy przypadków i fragment zewnętrznego zestawienia wyników. Jego commit na `analysis/tool-documentation-research@682c7fb` pozostaje odizolowany; nie scalono go ani nie użyto do hipotez.

Po tych incydentach ocenę zaczęto ponownie w nowych kontekstach, wyłącznie z bezpośrednimi adresami z `labels/primary_source_index.csv`, bez ogólnego wyszukiwania i podglądów. Wcześniejsze próby nie wnoszą etykiet ani hipotez. Ograniczony dostęp do źródeł może zwiększać liczbę `UNVERIFIED`; nie zastępuje walidacji ludzkiej. Historia odrzuconych gałęzi pozostaje do audytu.

## Ekspozycja w dokumencie SignFp

Rater A w wersji v2 otworzył dopuszczony bezpośredni adres zgłoszenia SignFp, którego treść zawierała wynik weryfikacji CIVER. Zatrzymał się bez pliku etykiet i commita; próbę odrzucono. Adres zgłoszenia wycofano z indeksu źródeł, pozostawiając odsyłacz do kodu. Późniejsze wersje protokołu wymagają zgłoszenia wyniku analizatora napotkanego w materiale pierwotnym i wyłączenia tego adresu przed nową próbą.

## Ekspozycja w zgłoszeniu Ekubo

Rater A v3 i rater B v2 przerwali pracę po otwarciu bezpośredniego zgłoszenia Ekubo, zawierającego świadka i przypisanie do zkFuzz. Żadna próba nie dostarczyła etykiet ani commita. Przejściowe pliki PDF i tekstowe ratera B pozostały w odrzuconym worktree jako dowód incydentu; nie używano ich ponownie. Zgłoszenie wycofano, kod źródłowy zachowano w indeksie. Oddzielny, nieślepy przesiew dokładnych adresów zapisano w `labels/source_screening_log.csv`; źródła z oznakami wyników lub niepełną kontrolą wstrzymano. Raterom zabroniono pobierania PDF do rzadkich worktree.

Dokument audytowy może zawierać własny dowód lub świadka bez ujawniania wyników tego badania. Samo trafienie słowa w przesiewie nie dowodzi ekspozycji; wspomniane zgłoszenia SignFp i Ekubo zawierały jednak wyniki analizatorów. Niewykorzystane próby pozostają w historii, a ewentualne przywrócenie adresu wymaga nowego, udokumentowanego przesiewu i nowej próby etykietowania.

## Przejściowy skrypt ratera A v4

Rater A v4 krótko używał skryptu `/private/tmp/create_labels_a.py` poza wydzielonym worktree, a następnie go usunął. Nie zaobserwowano wyników tego skryptu. Etykiety v4 pozostały prowizoryczne; do końcowego zestawu wybrano niezależnie przygotowane wersje v5. To ograniczenie izolacji jest jawne, mimo że v4 nie zasila wyników.

## Kontrole poprawione i powtórzenia

Porównania z wersjami poprawionymi nie dało się oszacować z wybranych przebiegów. Referencje commitów są kandydatami; żadna nie została niezależnie potwierdzona jako kompilowalna kontrola tego samego wejścia. Wszystkie wiersze `patched` pozostają `not_run` z przyczyną. Nie zmieniono mianownika wersji podatnej ani zamrożonych kryteriów. [Decyzje o poprawkach](DECISIONS.md), [mapa](../data/patched_map.csv).

Wybrany przebieg kanoniczny obejmuje jedno wykonanie konfiguracji. Nie zapisano centralnego ziarna losowego; dodatkowych powtórzeń ze znanym ziarnem nie wykonano w obecnym materiale i budżecie. Wynik fuzzingu jest pojedynczym ograniczonym wyszukiwaniem, nie estymatorem częstości. [Środowisko](05_environment.md). Osobny eksperyment może uzupełnić te braki bez zmiany obecnego mianownika lub zamrożonych hipotez.
