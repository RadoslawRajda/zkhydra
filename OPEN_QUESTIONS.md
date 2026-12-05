# Otwarte pytania — checkpoint 0

1. Wskazany `output/circom-security-direct` jest kompletny pod względem plików tool_output, ale wskazany `output/circom-security-original` jest przerwany: zawiera 14 katalogów przypadków, 13 z 67 plikami `tool_output.json` i tylko 9 plików `target.json`, bez `summary.json`; główny log zapisuje dispatch 45 jednostek i urywa się po `[9/45]`. Czy brakujące komórki original oznaczyć jako not_run, czy istnieje inny właściwy przebieg? Czy łączyć controlled 30 direct i own 16 direct mimo różnych `git_head`, a jeśli tak, według jakich zasad? Czy włączyć powtórzenia i smoke tests?
2. Status rewizji źródła deklarowanego przypadku nie został niezależnie zweryfikowany. Czy istnieją zapisane wyniki na poprawionych wersjach oraz mapa poprawka/commit dla każdego przypadku, szczególnie 16 dodatkowych? Manifest nie zawiera osobnego pola patch; dostępność wszystkich poprawek jest UNVERIFIED.
3. Czy 30 wejść direct odwołujących się do `zkbugs:` i 16 pozostałych odpowiada dokładnie podziałowi „30 z zkbugs / 16 dodanych ręcznie”? Sama ścieżka nie dowodzi historii autorstwa.
4. Jak traktować original, jeśli manifest wskazuje lokalny wrapper zamiast pełnego wejścia projektu, oraz przypadek SignFp, którego original manifest oznacza jako niedostępny?
5. Gdzie znajdują się pełne identyfikatory wersji narzędzi, obrazy, rzeczywiste czasy, ziarna oraz mapowanie ścieżek kontenera na hosta dla wybranych przebiegów? Część wersji w metadanych jest null, a ziarno nie jest podane.
6. Plan fazy 1 wymienia `no_report` jako wynik tymczasowy, ale pomija go w docelowym enum; jak zapisać ten stan bez niezgodności schematu? Ustalić przed normalizacją.
7. Czy istnieją inne surowe dane, konfiguracje lub wcześniejsze rozstrzygnięcia, które należy zachować jako źródło? Źródła zewnętrzne, pełne pokrycie i kompilowalność nie zostały sprawdzone.

Przed kolejną fazą proszę o przegląd audytu i decyzje dotyczące danych wejściowych. Żaden wynik według klasy podatności nie został obliczony ani sprawdzony.
