# ZKsync SSO — zakresy arytmetyczne przy odzyskiwaniu konta

## Ustalenie audytu

Moonsong Labs i Matter Labs opracowały obwody Circom służące do potwierdzania kontroli nad kontem dostawcy SSO, m.in. na potrzeby odzyskiwania dostępu do inteligentnego portfela. OpenZeppelin opisał niejednoznaczność części danych wejściowych i nadał ustaleniu ważność **Medium**. Skutki opisane w raporcie obejmują możliwość błędnych porównań długości pól JWT oraz uzyskania tej samej wewnętrznej reprezentacji z różnych wartości nonce. W audycie nie ustalono konkretnego scenariusza wykorzystania tych nieprawidłowości. [OpenZeppelin, *SSO Account Recovery Circuits Audit*, „System Overview” i „Non-Determinism of Some Inputs”](https://www.openzeppelin.com/news/sso-account-recovery-circuits-audit)

## Przyczyna i rodzina

Porównania długości zakładały zakres bitowy, którego obwód nie wymuszał. Pakowanie nonce do pojedynczego elementu ciała mogło przekraczać zakres tej reprezentacji. Te dwa mechanizmy uzasadniają rodzinę **D** w taksonomii badania (arytmetyka ciała i zakresy). Audyt osobno opisuje niejednoznaczność kodowania base64url współwystępującą w tym samym ustaleniu. Raport potwierdza poprawki w commicie `5d02de9`. [OpenZeppelin, „Non-Determinism of Some Inputs”](https://www.openzeppelin.com/news/sso-account-recovery-circuits-audit)

Data publicznego raportu — 15 maja 2025 r. Faktyczne wykorzystanie i kwota zagrożonych środków — `UNVERIFIED`. [OpenZeppelin, *SSO Account Recovery Circuits Audit*](https://www.openzeppelin.com/news/sso-account-recovery-circuits-audit)

## Wyniki narzędzi

**TODO po niezależnej adjudykacji detekcji** — uzupełnić wyniki narzędzi i wyjaśnić na ich podstawie, dlaczego sprawdzenie zadanej własności wykryło albo pominęło defekt.
