# ZK Email — dekodowanie znacznika czasu DKIM

## Ustalenie audytu

Obwód uwierzytelniania poczty ZK Email odczytywał znacznik czasu z nagłówka DKIM, a kontrakt mógł wymagać, aby kolejne znaczniki czasu rosły. Zellic ustalił, że obwód mógł zawyżyć wartość odczytaną ze starszego podpisu. Przy aktywnej kontroli kolejności zawyżona wartość zapisana w kontrakcie mogła blokować akceptację kolejnych dowodów. Zellic ocenił ważność ustalenia jako **Low**. [Zellic, *ZK Email Comprehensive Security Assessment*, §3.9, s. 28–29 PDF](https://zk.email/blog-media/zkemail-audit/zellic-audit-report.pdf)

## Przyczyna i rodzina

Ekstrakcja znacznika dopuszczała wynik krótszy niż bufor przekazywany do konwertera. Konwerter zakładał, że każdy bajt jest cyfrą dziesiętną, i uwzględniał w obliczeniu również bajt dopełnienia. To rodzina **B** w taksonomii badania (błędna semantyka konwersji). Raport wskazuje poprawkę w commicie `b7fc2f6f`, która sprawdza poprawność bajtów cyfr. [Zellic, §3.9, s. 28–29 PDF](https://zk.email/blog-media/zkemail-audit/zellic-audit-report.pdf)

Dzień publicznego ujawnienia — `UNVERIFIED`. Raport jest datowany na 30 sierpnia 2024 r. Faktyczne wykorzystanie i kwota zagrożonych środków — `UNVERIFIED`.

## Wyniki narzędzi

**TODO po niezależnej adjudykacji detekcji** — uzupełnić wyniki narzędzi i wyjaśnić na ich podstawie, dlaczego sprawdzenie zadanej własności wykryło albo pominęło defekt.
