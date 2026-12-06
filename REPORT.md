# Luka detekcji podatności w obwodach ZK dla systemów blockchain

## Streszczenie

Zbadano 46 przypadków (30 z przypiętego zbioru zkbugs i 16 dodanych w korpusie) oraz 552 skonfigurowane jednostki case–narzędzie–tryb wersji podatnej. W trybie direct potwierdzono przypisanie ścisłe w 2 przypadkach, a na progu szerokim w 3. Pozostałe przypadki obejmują awarie, wyniki niejednoznaczne, obserwacje poza własnością narzędzia i niesprawdzone obowiązki; brak potwierdzonej detekcji nie jest dowodem niewykrywalności.

## Metodologia i pochodzenie

Wszystkie 46 przypadków używa DSL Circom (46 wskazań). Źródła i rewizje utrwala [manifest](data/cases_manifest.csv), a [metadane](data/cases_meta.csv) zachowują dowód pochodzenia i poziom pewności. W original występuje 39 domknięć zależności projektu, 6 lokalnych wrapperów i 1 wejście niedostępne. Tylko pierwszy zakres wchodzi do porównań direct–original; nazwa original nie oznacza poprawionej wersji. Kandydat na commit poprawki zapisano dla 38 przypadków, lecz liczba zweryfikowanych kontroli poprawionych wynosi 0.

Oba kanoniczne przebiegi wskazują źródłowy commit `2c632bd2075f5da0add93a98044295eadf9816ee` oraz lokalny identyfikator obrazu `sha256:2a439a6a810a6ee01726ae10410cf96b97bfc79e8250b00d055a9d4fd9b3cd79`. W original 4 cele zatrzymały się na wspólnej kompilacji, zanim wywołano dalsze narzędzia; wpisy te są awariami przygotowania, nie wynikami negatywnymi. [Rejestr](results/runs_final.csv), [środowisko](docs/05_environment.md).

| Tryb | Run ID | Cele dostępne | Wyniki narzędzi | Skrócone przez kompilację | Niedostępne |
| --- | --- | --- | --- | --- | --- |
| direct | circom-security-direct-20261206T013713Z | 46 | 276 | 0 | 0 |
| original | circom-security-original-20261206T013713Z | 45 | 258 | 12 | 6 |

Przypadki pochodzą z 25 zapisanych projektów. Podział warstw i rodzin zachowuje etykiety niezweryfikowane; nie jest rozkładem populacji.

| Warstwa | Przypadki |
| --- | --- |
| Circuit | 26 |
| Frontend | 1 |
| Integration | 2 |
| UNVERIFIED | 17 |

| Rodzina | Przypadki |
| --- | --- |
| A | 10 |
| B | 11 |
| C | 1 |
| D | 4 |
| E | 3 |
| UNVERIFIED | 17 |

| Źródło | Przypadki | Przypadki TP-strict direct | Przypadki TP-loose direct |
| --- | --- | --- | --- |
| manual | 16 | 2 | 2 |
| zkbugs | 30 | 0 | 1 |

2 agentów oznaczało przypadki w rzadkich worktree bez zmaterializowanych wyników narzędzi. Ostatecznie sklasyfikowano 29, a 17 pozostawiono jako `UNVERIFIED` z przyczyną. Zgodność jest miarą zgodności agentów, nie niezależnej walidacji ludzkiej. Wspólne abstencje podnoszą współczynnik liczony na wszystkich przypadkach. [Protokół i ograniczenia](docs/label_adjudication.md).

| Wymiar | Zakres | n | κ | bootstrap 95% CI |
| --- | --- | --- | --- | --- |
| rodzina | wszystkie, także wspólne UNVERIFIED | 46 | 0,855 | 0,725–0,970 |
| rodzina | obie oceny klasyfikowalne | 29 | 0,759 | 0,541–0,948 |
| kategoria SoK | wszystkie, także wspólne UNVERIFIED | 46 | 0,964 | 0,888–1,000 |
| kategoria SoK | obie oceny klasyfikowalne | 29 | 0,903 | 0,711–1,000 |
| warstwa | wszystkie, także wspólne UNVERIFIED | 46 | 1,000 | 1,000–1,000 |
| warstwa | obie oceny klasyfikowalne | 29 | 1,000 | 1,000–1,000 |

Próba niezależnej oceny obejmowała 83 losowo wybrane wiersze z kolejki oceny; pierwotne i niezależne decyzje zgodziły się dla 72 (86,7%). Rozbieżności oceniono odrębnie, zachowując obie wersje i [rejestr rozstrzygnięć](review/disagreement_resolution.csv). To również porównanie agentów, a nie ocena człowieka. [Próba](review/independent_sample.csv), [decyzje](review/independent_adjudication.csv).

Przed analizą zamrożono [macierz własności i hipotez](hypotheses/hypotheses.yaml) tagiem `hypotheses-frozen`; bramka sprawdza jego przodka i identyczność pliku. 6 adapterów mierzy własności zastępcze: diagnostyki źródła, jednoznaczność wyjść względem wejść lub zgodność śladu z ograniczeniami. Takie własności nie obejmują automatycznie polityki biznesowej, powiązania dowodu z transakcją ani bezpieczeństwa backendu. [Własności i źródła](docs/03_tool_properties.md), [kryteria przypisania](docs/04_detection_criteria.md).

W [rejestrze](results/runs_final.csv) `raw_outcome` zachowuje komunikat wykonania, a `adjudicated_outcome` określa przypisanie do głównej wady. TP-strict wymaga wskazania przyczyny lub naruszenia w badanym interfejsie; próg TP-loose obejmuje relewantny, lecz niepełny proxy. `tool_failure`, `not_run` i puste decyzje pozostają odrębnymi stanami. W operacyjnym recall niepotwierdzone przypisania i awarie pozostają w mianowniku; recall warunkowy wyklucza awarie, lecz nadal nie dowodzi, że nierozstrzygnięty wynik jest negatywny. Przedziały Wilsona opisują niepewność proporcji przy zadanym mianowniku; granice identyfikacyjne dla nierozstrzygniętych stanów mają inne znaczenie.

## Wyniki wykonywania i przypisania

W 552 komórkach wersji podatnej rejestr zapisuje: detected_loose=3, detected_strict=5, in_scope_missed=4, not_run=6, out_of_scope_by_design=165, tool_failure=215, unresolved=154. Pozostałe 552 wiersze dotyczą planowanych konfiguracji poprawionych; bez zweryfikowanej kontroli nie dostarczają stopy fałszywych alarmów. Szczegóły awarii w podziale na tryb, rodzinę, narzędzie i typ znajdują się w [tabeli](results/phase5/failure_taxonomy.csv).

| Narzędzie | Typ awarii | Komórki |
| --- | --- | --- |
| circom_civer | other | 3 |
| circom_civer | timeout | 30 |
| circom_civer | unsupported_feature | 34 |
| circomspect | compile_error | 1 |
| circomspect | unsupported_feature | 1 |
| conscs | compile_error | 2 |
| conscs | other | 13 |
| conscs | timeout | 27 |
| ecneproject | compile_error | 2 |
| ecneproject | other | 3 |
| ecneproject | timeout | 21 |
| picus | compile_error | 2 |
| picus | other | 8 |
| picus | timeout | 19 |
| zkfuzz | other | 6 |
| zkfuzz | timeout | 39 |
| zkfuzz | unsupported_feature | 4 |

Podział awarii według trybu i rodziny obejmuje także `UNVERIFIED`; rodzina oznacza etykietę przypadku, nie przyczynę awarii.

| Tryb | Rodzina | Awarie |
| --- | --- | --- |
| direct | A | 21 |
| direct | B | 19 |
| direct | C | 3 |
| direct | D | 10 |
| direct | E | 5 |
| direct | UNVERIFIED | 26 |
| original | A | 26 |
| original | B | 37 |
| original | C | 3 |
| original | D | 13 |
| original | E | 4 |
| original | UNVERIFIED | 48 |

| Typ awarii | Komórki |
| --- | --- |
| compile_error | 7 |
| other | 33 |
| timeout | 136 |
| unsupported_feature | 39 |

### Rodziny × metody — direct

Każda komórka rodzina–metoda liczy przypadek raz, także gdy metoda ma kilka narzędzi. Dla unii metod wykrycie wystarcza w jednym narzędziu, natomiast awarię metody zapisuje się tylko wtedy, gdy zawiodły wszystkie jej narzędzia; zero awarii metody nie oznacza zera awarii wywołań. `n` jest mianownikiem operacyjnym; recall warunkowy wyklucza awarie metody. Wartości dla `UNVERIFIED`, źródła i pewności etykiety, original oraz wszystkie granice identyfikacyjne są w [pełnej tabeli](results/phase5/family_method.csv).

| Rodz. | Metoda | n | Strict | Loose | Strict eff. [95% CI] | Loose eff. [95% CI] | Strict war. [95% CI] | In-scope missed | Poza zakresem | Awarie | Nierozstrz. |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A | fuzzing | 10 | 1 | 1 | 10,0% [1,8%–40,4%] | 10,0% [1,8%–40,4%] | 25,0% [4,6%–69,9%] | 0 | 3 | 6 | 0 |
| A | static | 10 | 0 | 0 | 0,0% [0,0%–27,8%] | 0,0% [0,0%–27,8%] | 0,0% [0,0%–27,8%] | 0 | 6 | 0 | 4 |
| A | symbolic | 10 | 2 | 2 | 20,0% [5,7%–51,0%] | 20,0% [5,7%–51,0%] | 20,0% [5,7%–51,0%] | 0 | 1 | 0 | 7 |
| B | fuzzing | 11 | 0 | 0 | 0,0% [0,0%–25,9%] | 0,0% [0,0%–25,9%] | 0,0% [0,0%–35,4%] | 0 | 7 | 4 | 0 |
| B | static | 11 | 0 | 0 | 0,0% [0,0%–25,9%] | 0,0% [0,0%–25,9%] | 0,0% [0,0%–27,8%] | 0 | 8 | 1 | 2 |
| B | symbolic | 11 | 0 | 0 | 0,0% [0,0%–25,9%] | 0,0% [0,0%–25,9%] | 0,0% [0,0%–25,9%] | 0 | 2 | 0 | 9 |
| C | fuzzing | 1 | 0 | 0 | 0,0% [0,0%–79,3%] | 0,0% [0,0%–79,3%] | 0,0% [0,0%–79,3%] | 0 | 0 | 0 | 1 |
| C | static | 1 | 0 | 0 | 0,0% [0,0%–79,3%] | 0,0% [0,0%–79,3%] | 0,0% [0,0%–79,3%] | 0 | 1 | 0 | 0 |
| C | symbolic | 1 | 0 | 0 | 0,0% [0,0%–79,3%] | 0,0% [0,0%–79,3%] | 0,0% [0,0%–79,3%] | 0 | 0 | 0 | 1 |
| D | fuzzing | 4 | 0 | 0 | 0,0% [0,0%–49,0%] | 0,0% [0,0%–49,0%] | 0,0% [0,0%–79,3%] | 1 | 0 | 3 | 0 |
| D | static | 4 | 0 | 0 | 0,0% [0,0%–49,0%] | 0,0% [0,0%–49,0%] | 0,0% [0,0%–49,0%] | 0 | 1 | 0 | 3 |
| D | symbolic | 4 | 0 | 0 | 0,0% [0,0%–49,0%] | 0,0% [0,0%–49,0%] | 0,0% [0,0%–49,0%] | 0 | 0 | 0 | 3 |
| E | fuzzing | 3 | 0 | 0 | 0,0% [0,0%–56,1%] | 0,0% [0,0%–56,1%] | 0,0% [0,0%–79,3%] | 0 | 1 | 2 | 0 |
| E | static | 3 | 0 | 0 | 0,0% [0,0%–56,1%] | 0,0% [0,0%–56,1%] | 0,0% [0,0%–56,1%] | 0 | 3 | 0 | 0 |
| E | symbolic | 3 | 0 | 0 | 0,0% [0,0%–56,1%] | 0,0% [0,0%–56,1%] | 0,0% [0,0%–56,1%] | 0 | 1 | 0 | 2 |

### Wrażliwość na pewność etykiety

Po ograniczeniu do etykiet o wysokiej pewności w przekrojach rodzina–metoda pozostaje 21 przypadków w całym korpusie. Ta analiza nie zastępuje mianownika wszystkich przypadków; niezweryfikowane rodziny pozostają w rozliczeniu korpusu, lecz nie mają wiersza stopy rodzinnej. [Wszystkie przekroje pewności i źródła](results/phase5/family_method.csv).

| Rodz. | Metoda | n wysokiej pewności | Strict | Strict eff. [95% CI] | Nierozstrz. |
| --- | --- | --- | --- | --- | --- |
| A | fuzzing | 8 | 1 | 12,5% [2,2%–47,1%] | 0 |
| A | static | 8 | 0 | 0,0% [0,0%–32,4%] | 4 |
| A | symbolic | 8 | 2 | 25,0% [7,1%–59,1%] | 6 |
| B | fuzzing | 7 | 0 | 0,0% [0,0%–35,4%] | 0 |
| B | static | 7 | 0 | 0,0% [0,0%–35,4%] | 1 |
| B | symbolic | 7 | 0 | 0,0% [0,0%–35,4%] | 5 |
| C | fuzzing | 1 | 0 | 0,0% [0,0%–79,3%] | 1 |
| C | static | 1 | 0 | 0,0% [0,0%–79,3%] | 0 |
| C | symbolic | 1 | 0 | 0,0% [0,0%–79,3%] | 1 |
| D | fuzzing | 3 | 0 | 0,0% [0,0%–56,1%] | 0 |
| D | static | 3 | 0 | 0,0% [0,0%–56,1%] | 2 |
| D | symbolic | 3 | 0 | 0,0% [0,0%–56,1%] | 2 |
| E | fuzzing | 2 | 0 | 0,0% [0,0%–65,8%] | 0 |
| E | static | 2 | 0 | 0,0% [0,0%–65,8%] | 0 |
| E | symbolic | 2 | 0 | 0,0% [0,0%–65,8%] | 1 |

### Rodziny × narzędzia — direct

Narzędzia w tej samej metodzie i dwa tryby tego samego przypadku nie są niezależnymi replikami. Pełne przekroje, w tym wrażliwość na pewność etykiety, są w [tabeli](results/phase5/family_tool.csv).

| Rodz. | Narzędzie | n | Strict | Loose | Strict eff. [95% CI] | Loose eff. [95% CI] | Strict war. [95% CI] | In-scope missed | Poza zakresem | Awarie | Nierozstrz. |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A | zkfuzz | 10 | 1 | 1 | 10,0% [1,8%–40,4%] | 10,0% [1,8%–40,4%] | 25,0% [4,6%–69,9%] | 0 | 3 | 6 | 0 |
| A | circomspect | 10 | 0 | 0 | 0,0% [0,0%–27,8%] | 0,0% [0,0%–27,8%] | 0,0% [0,0%–27,8%] | 0 | 6 | 0 | 4 |
| A | circom_civer | 10 | 1 | 1 | 10,0% [1,8%–40,4%] | 10,0% [1,8%–40,4%] | 50,0% [9,5%–90,5%] | 0 | 1 | 8 | 0 |
| A | conscs | 10 | 1 | 1 | 10,0% [1,8%–40,4%] | 10,0% [1,8%–40,4%] | 14,3% [2,6%–51,3%] | 0 | 6 | 3 | 0 |
| A | ecneproject | 10 | 0 | 2 | 0,0% [0,0%–27,8%] | 20,0% [5,7%–51,0%] | 0,0% [0,0%–27,8%] | 0 | 7 | 0 | 1 |
| A | picus | 10 | 1 | 1 | 10,0% [1,8%–40,4%] | 10,0% [1,8%–40,4%] | 16,7% [3,0%–56,4%] | 0 | 5 | 4 | 0 |
| B | zkfuzz | 11 | 0 | 0 | 0,0% [0,0%–25,9%] | 0,0% [0,0%–25,9%] | 0,0% [0,0%–35,4%] | 0 | 7 | 4 | 0 |
| B | circomspect | 11 | 0 | 0 | 0,0% [0,0%–25,9%] | 0,0% [0,0%–25,9%] | 0,0% [0,0%–27,8%] | 0 | 8 | 1 | 2 |
| B | circom_civer | 11 | 0 | 0 | 0,0% [0,0%–25,9%] | 0,0% [0,0%–25,9%] | 0,0% [0,0%–43,4%] | 0 | 4 | 6 | 1 |
| B | conscs | 11 | 0 | 0 | 0,0% [0,0%–25,9%] | 0,0% [0,0%–25,9%] | 0,0% [0,0%–32,4%] | 0 | 6 | 3 | 2 |
| B | ecneproject | 11 | 0 | 0 | 0,0% [0,0%–25,9%] | 0,0% [0,0%–25,9%] | 0,0% [0,0%–29,9%] | 0 | 8 | 2 | 1 |
| B | picus | 11 | 0 | 0 | 0,0% [0,0%–25,9%] | 0,0% [0,0%–25,9%] | 0,0% [0,0%–32,4%] | 0 | 8 | 3 | 0 |
| C | zkfuzz | 1 | 0 | 0 | 0,0% [0,0%–79,3%] | 0,0% [0,0%–79,3%] | 0,0% [0,0%–79,3%] | 0 | 0 | 0 | 1 |
| C | circomspect | 1 | 0 | 0 | 0,0% [0,0%–79,3%] | 0,0% [0,0%–79,3%] | 0,0% [0,0%–79,3%] | 0 | 1 | 0 | 0 |
| C | circom_civer | 1 | 0 | 0 | 0,0% [0,0%–79,3%] | 0,0% [0,0%–79,3%] | niedostępny | 0 | 0 | 1 | 0 |
| C | conscs | 1 | 0 | 0 | 0,0% [0,0%–79,3%] | 0,0% [0,0%–79,3%] | niedostępny | 0 | 0 | 1 | 0 |
| C | ecneproject | 1 | 0 | 0 | 0,0% [0,0%–79,3%] | 0,0% [0,0%–79,3%] | niedostępny | 0 | 0 | 1 | 0 |
| C | picus | 1 | 0 | 0 | 0,0% [0,0%–79,3%] | 0,0% [0,0%–79,3%] | 0,0% [0,0%–79,3%] | 0 | 1 | 0 | 0 |
| D | zkfuzz | 4 | 0 | 0 | 0,0% [0,0%–49,0%] | 0,0% [0,0%–49,0%] | 0,0% [0,0%–79,3%] | 1 | 0 | 3 | 0 |
| D | circomspect | 4 | 0 | 0 | 0,0% [0,0%–49,0%] | 0,0% [0,0%–49,0%] | 0,0% [0,0%–49,0%] | 0 | 1 | 0 | 3 |
| D | circom_civer | 4 | 0 | 0 | 0,0% [0,0%–49,0%] | 0,0% [0,0%–49,0%] | niedostępny | 0 | 0 | 4 | 0 |
| D | conscs | 4 | 0 | 0 | 0,0% [0,0%–49,0%] | 0,0% [0,0%–49,0%] | 0,0% [0,0%–65,8%] | 0 | 2 | 2 | 0 |
| D | ecneproject | 4 | 0 | 1 | 0,0% [0,0%–49,0%] | 25,0% [4,6%–69,9%] | 0,0% [0,0%–49,0%] | 0 | 3 | 0 | 0 |
| D | picus | 4 | 0 | 0 | 0,0% [0,0%–49,0%] | 0,0% [0,0%–49,0%] | 0,0% [0,0%–56,1%] | 0 | 3 | 1 | 0 |
| E | zkfuzz | 3 | 0 | 0 | 0,0% [0,0%–56,1%] | 0,0% [0,0%–56,1%] | 0,0% [0,0%–79,3%] | 0 | 1 | 2 | 0 |
| E | circomspect | 3 | 0 | 0 | 0,0% [0,0%–56,1%] | 0,0% [0,0%–56,1%] | 0,0% [0,0%–56,1%] | 0 | 3 | 0 | 0 |
| E | circom_civer | 3 | 0 | 0 | 0,0% [0,0%–56,1%] | 0,0% [0,0%–56,1%] | 0,0% [0,0%–79,3%] | 0 | 1 | 2 | 0 |
| E | conscs | 3 | 0 | 0 | 0,0% [0,0%–56,1%] | 0,0% [0,0%–56,1%] | 0,0% [0,0%–56,1%] | 0 | 3 | 0 | 0 |
| E | ecneproject | 3 | 0 | 0 | 0,0% [0,0%–56,1%] | 0,0% [0,0%–56,1%] | 0,0% [0,0%–56,1%] | 0 | 3 | 0 | 0 |
| E | picus | 3 | 0 | 0 | 0,0% [0,0%–56,1%] | 0,0% [0,0%–56,1%] | 0,0% [0,0%–65,8%] | 0 | 2 | 1 | 0 |

![Mapa potwierdzonych przypisań strict według rodziny i narzędzia](figures/phase5/family_tool_strict.png)

*Wykres przypisań strict w direct. Zero oznacza brak potwierdzonego przypisania w tej komórce i może obejmować awarie oraz nierozstrzygnięte wyniki; nie dowodzi przeoczenia.* [PDF](figures/phase5/family_tool_strict.pdf).

### Direct i original

Na 234 wspólnie podjętych parach pełnego projektu P6 notuje awarie przygotowania/kompilacji: 19–24 direct oraz 30–49 original; różnica original minus direct ma granice 2,6–12,8 p.p. Dla 117 par symbolicznych z potwierdzonym wejściem do analizy P7 notuje timeout lub jawnie nierozstrzygalny werdykt: 27–28 direct oraz 39–50 original; różnica 9,4–19,7 p.p. Są to zakresy dla nieznanych etapów, a nie przedziały ufności. P8 ocenia 234 par podjętych w obu trybach: strict 4 direct i 1 original, a granica różnicy original minus direct wynosi od -72 do 46 par; wniosek: nierozstrzygnięta. Różnica przypisania może wynikać z zakresu wejścia, dostępności narzędzia i źródeł, nie wyłącznie ze skali projektu. [Etapy wykonania](results/operability/endpoints.json), [przypisanie](results/scientific/endpoints.json), [pełne pary](results/phase5/paired.csv).

### Kontrole poprawione, komplementarność i luka

Mapa wskazuje 38 kandydatów na poprawkę, lecz sprawdzonych kontroli jest 0; [tabela uruchomionych kontroli](results/phase5/patched.csv) ma 0 wierszy. Nie wyznaczono miarodajnej stopy fałszywych alarmów. Kandydatów nie utożsamiono z naprawionym obwodem. [Mapa poprawek](data/patched_map.csv).

Zachłanny zestaw narzędzi pokrywający obecnie potwierdzone w direct przypadki strict: circom_civer (+1), picus (+1). W [rejestrze pozostałych przypadków](results/phase5/gaps.csv) widnieje 44 bez potwierdzonego strict, w tym 43 z nierozstrzygniętym wynikiem i 1 bez przypisanego strict po dostępnej ocenie. To lista luk obserwacyjnych, nie dowód, że danej wady żadna metoda nie może wykryć. [Komplementarność](results/phase5/complementarity.csv), [sygnatury detekcji](results/phase5/detection_signatures.csv).

![Sygnatury narzędzi z potwierdzonym przypisaniem strict](figures/phase5/detection_signatures.png)

*Sygnatury dotyczą wyłącznie potwierdzonych przypisań strict w direct. Kategoria bez potwierdzenia obejmuje także awarie i wyniki nierozstrzygnięte; nie jest liczbą wykazanych przeoczeń.* [PDF](figures/phase5/detection_signatures.pdf).

## Interpretacja luki według własności

Macierz zamrożona przed analizą określa, czy dana metoda ma zidentyfikowaną własność zastępczą mogącą objąć rodzinę. Wynik obserwowany mówi wyłącznie, czy w badanym wejściu przypisano konkretny raport do głównej wady. Słowo „częściowy” nie jest prognozą liczbowej skuteczności, a brak przypisanego raportu nie dowodzi niemożliwości detekcji. Dla 165 komórek oceniono brak odpowiedniej własności w danym interfejsie; są to decyzje dla konkretnych wejść, nie dowód dla całej rodziny. Rodzina F ma w zamrożonej macierzy brak zidentyfikowanego proxy we wszystkich skonfigurowanych metodach, ale korpus nie dostarcza sklasyfikowanego przypadku F. Nie da się więc zmierzyć empirycznego recall tej rodziny. [Hipotezy](hypotheses/hypotheses.yaml), [kryteria](docs/04_detection_criteria.md).

| Rodz. | Metoda | Zakres teoretyczny | n direct | Strict | Loose | Nierozstrz. |
| --- | --- | --- | --- | --- | --- | --- |
| A | static | częściowy proxy | 10 | 0 | 0 | 4 |
| A | symbolic | częściowy proxy | 10 | 2 | 2 | 7 |
| A | fuzzing | częściowy proxy | 10 | 1 | 1 | 0 |
| B | static | częściowy proxy | 11 | 0 | 0 | 2 |
| B | symbolic | częściowy proxy | 11 | 0 | 0 | 9 |
| B | fuzzing | częściowy proxy | 11 | 0 | 0 | 0 |
| C | static | częściowy proxy | 1 | 0 | 0 | 0 |
| C | symbolic | brak zidentyfikowanego proxy | 1 | 0 | 0 | 1 |
| C | fuzzing | częściowy proxy | 1 | 0 | 0 | 1 |
| D | static | częściowy proxy | 4 | 0 | 0 | 3 |
| D | symbolic | częściowy proxy | 4 | 0 | 0 | 3 |
| D | fuzzing | częściowy proxy | 4 | 0 | 0 | 0 |
| E | static | częściowy proxy | 3 | 0 | 0 | 0 |
| E | symbolic | częściowy proxy | 3 | 0 | 0 | 2 |
| E | fuzzing | częściowy proxy | 3 | 0 | 0 | 0 |
| F | static | brak zidentyfikowanego proxy | 0 | — | — | — |
| F | symbolic | brak zidentyfikowanego proxy | 0 | — | — | — |
| F | fuzzing | brak zidentyfikowanego proxy | 0 | — | — | — |

## Weryfikacja hipotez zarejestrowanych przed analizą

Przegląd dokumentacji potwierdził jawny oracle odrzucenia wygenerowanego świadka dla 1 z 6 adapterów: zkfuzz. To stwierdzenie o udokumentowanej funkcji, nie dowód jej przeniesienia na inny projekt. Nominalny limit wywołania wynosił 600 s i nie stanowi gwarancji budżetu całego przebiegu. [Dowód](results/scientific/endpoints.json).

| Hipoteza | Stan | Uzasadnienie | Dowód |
| --- | --- | --- | --- |
| P1 | nierozstrzygnięta | zakwalifikowane=12; wspierające=3; nierozstrzygnięte=9; możliwe sprzeczne=0–9 | [results/scientific/endpoints.json](results/scientific/endpoints.json) |
| P2 | nierozstrzygnięta | zakwalifikowane=12; wspierające=10; nierozstrzygnięte=2; możliwe sprzeczne=0–2 | [results/scientific/endpoints.json](results/scientific/endpoints.json) |
| P3 | nierozstrzygnięta | werdykt braku rozwiązania: 8 kwalifikowanych, 2 wspierających; odrzucenie świadka: 12 kwalifikowanych, 4 wspierających; pozostałe nierozstrzygnięte | [results/scientific/endpoints.json](results/scientific/endpoints.json) |
| P4 | brak podstaw do testu | kwalifikowane zewnętrzne obowiązki=0 | [results/scientific/endpoints.json](results/scientific/endpoints.json) |
| P5 | potwierdzona w badanym zakresie | zgodne diagnostyki=275/275; przebiegi tylko z uwagami=8/8 | [results/operability/endpoints.json](results/operability/endpoints.json) |
| P6 | potwierdzona w badanym zakresie | sparowane próby=234; różnica original−direct=6–30 | [results/operability/endpoints.json](results/operability/endpoints.json) |
| P7 | potwierdzona w badanym zakresie | sparowane próby=117; różnica original−direct=11–23 | [results/operability/endpoints.json](results/operability/endpoints.json) |
| P8 | nierozstrzygnięta | sparowane próby=234; strict direct=4; strict original=1; różnica od -72 do 46 | [results/scientific/endpoints.json](results/scientific/endpoints.json) |

Tabela jawnych kontrprzykładów zawiera 0 wierszy. Brak sprzeczności na udokumentowanym podzbiorze nie potwierdza twierdzenia uniwersalnego. [Kontrprzykłady](results/phase5/prediction_contradictions.csv).

## Reprezentatywność i szacowanie luki

Korpus zawiera 46 przykładów Circom. W zbiorze danych udostępnionym przez autorów SoK Circom przypisano 29 z 99 ustaleń warstwy obwodu. Próba nie jest losowana z SoK; koncentracja na Circom i nadreprezentacja przypadków zkbugs ograniczają przenoszenie wyników. Daty ujawnienia są niekompletne, więc nie wyznaczono trendu czasowego. [Tabela ram odniesienia](results/phase5/representativeness.csv), [zbiór autorów](https://docs.google.com/spreadsheets/d/1E97ulMufitGSKo_Dy09KYGv-aBcLPXtlN5QUpwyv66A/edit), [SoK, tabela warstw](https://www.usenix.org/system/files/usenixsecurity24-chaliasos.pdf#page=7).

W scenariuszu eksploracyjnym dla wszystkich etykiet przedział przypisań niewykrytych wynosi 78,2%–93,0%; obwiednia niepewności Wilsona 55,7%–98,0%. Jest to analiza założeń, **nie estymator częstości w populacji**. Z 141 ustaleń SoK mapowanie obejmuje 120, a 21 pozostaje bez przypisania. Wkład 23/141 z warstwy backendowej F jest wyłącznie założeniem o zakresie skonfigurowanych narzędzi: korpus nie ma przykładu F, zatem nie ma empirycznej stopy ani przedziału Wilsona dla F. Założenia: rozłączne mapowanie kategorii SoK, przeniesienie odsetków przypadków direct wewnątrz rodzin, brak skonfigurowanego proxy dla F zgodnie z zamrożoną macierzą oraz skrajne warianty dla kategorii bez przypisania. Obwiednia Wilsona nie obejmuje błędu doboru i nie jest wspólnym przedziałem ufności. [Obliczenia](results/phase5/sok_extrapolation.csv), [mapowanie](results/phase5/sok_gap_by_family.csv).

## Studia przypadków

Dobór ustalono przed oglądaniem wyników narzędzi. Każdy opis rozdziela ustalenie audytu, badany interfejs i zarejestrowaną detekcję. [Uzasadnienie wyboru](docs/case_studies/SELECTION.md).

| Przypadek | Rodzina |
| --- | --- |
| [Self: fałszywy dowód Merkle](docs/case_studies/zksecurity_missing_boolean_constraints_in_the_merkle_tree_path_leads_to_an_attacker_being_able_to_craft_a_fake_merkle_proof_for_an_arbitrary_leaf.md) | A |
| [Zellic: znacznik czasu DKIM](docs/case_studies/zellic-dkim-nine-digit-timestamp.md) | B |
| [OpenZeppelin: odzyskiwanie konta SSO](docs/case_studies/openzeppelin_non_determinism_of_some_inputs.md) | D |
| [Arianee: przejęcie dowodu kredytu](docs/case_studies/veridise_creditnoteproofs_can_be_stolen.md) | E |

## Zagrożenia dla trafności

Próba liczy 46 przypadków jednego DSL i nie zapewnia wnioskowania populacyjnego. 17 etykiet rodzin pozostaje `UNVERIFIED`. Nie ma końcowych etykiet o `label_source=authored_case`; to nie dowodzi niezależności przypadków dodanych ręcznie. Raterzy i adjudykatorzy są agentami, a próbka ludzka nie została oceniona. Tryby direct i original nie oznaczają równoważności interfejsów; full_project to domknięcie zależności entrypointu, a nie cały kod projektu. Historyczny przebieg original był przerwany z przyczyn niezachowanych w obecnych logach; do analizy wybrano nową kompletną parę przebiegów. Obraz ma zapisany lokalny identyfikator, lecz część narzędzi i zależności nie była przypięta do niezmiennych rewizji, a centralne ziarno losowe jest nieznane. Nie przeprowadzono powtórzeń dających estymację wariancji fuzzingu. Rzadkie worktree były izolacją materializacji, nie twardą kontrolą dostępu: wspólny magazyn Git nadal zawierał starsze artefakty osiągalne przez polecenia niskiego poziomu. Incydenty ekspozycji opisano w odstępstwach. Dane surowe są lokalną, sprawdzoną sumami migawką poza Git; zdalny klon wymaga udostępnienia jej osobno. Poziomy strict/loose oraz wnioskowanie out_of_scope wymagają osądu i mogą być wrażliwe na zmianę kontekstu lub dokumentacji. [Środowisko](docs/05_environment.md), [decyzje](docs/DECISIONS.md), [odstępstwa](docs/DEVIATIONS.md).

## Dalsze prace

Kolejny etap powinien dodać wiersze dla narzędzi LLM i analiz ręcznych z tym samym dwustopniowym schematem, prowadząc osobną ślepą ocenę. Warto zbudować poprawione kontrole po weryfikacji commitów oraz odtworzyć eksperymenty ze znanymi ziarnami. Przenoszenie na inne DSL wymaga nowych korpusów i narzędzi, a wykrywanie wad integracyjnych wymaga jawnego modelu związku kontrakt–dowód i transakcyjnego zamiaru. [Schemat danych](docs/01_data_schema.md), [pakiet opcjonalnej kontroli ludzkiej](validation/README.md).

## Odtwarzalność

Wszystkie liczby w tym raporcie pochodzą z danych i skryptów w repozytorium. `make all RAW_SOURCE=/absolute/path/to/data/raw` najpierw sprawdza zamrożenie hipotez, potem integralność migawki, rejestry, punkty końcowe i tabele. Ten raport odtwarza `python3 scripts/detection_gap/generate_report.py --write`; `--check` porównuje gotowy tekst i ponownie generuje tabele fazy 5. SHA-256 końcowego rejestru: `534a8277eee9fb49f3e29e5ad12473c8c69f976a4d9f95a5027f8a2669538d4a`; SHA-256 punktów końcowych: `877e838c05e9c81e4935f24caa90f6a72b6ec54c41e07533411b558fa464e9a7`. [Instrukcja](README.md), [weryfikacja](docs/VERIFICATION.md).
