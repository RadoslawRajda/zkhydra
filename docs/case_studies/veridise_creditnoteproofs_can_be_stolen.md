# Arianee — powiązanie dowodu kredytu z operacją

## Ustalenie audytu

Rozszerzenie prywatności Arianee pozwalało wystawcom używać dowodu posiadania kredytu protokołu, m.in. przy aktualizacji zasobów cyfrowych. Veridise ustalił, że udostępniony dowód mógł doprowadzić do zużycia kredytu poza operacją zamierzoną przez wystawcę. Raport klasyfikuje to ryzyko jako **Critical** i oznacza ustalenie jako **Fixed**. [Veridise, *Full-Privacy Extension ZK Circuits*, §4.1.1, V-ARIA-VUL-001, s. 12–14 PDF](https://github.com/zksecurity/zkbugs/blob/a0eed744ba1a816acaa2fae597f4e79b4fd01aea/reports/documents/veridise-arianee.pdf)

## Przyczyna i rodzina

Protokół weryfikował dowód prawa do zasobu oraz dowód uprawnienia do zużycia kredytu, ale nie wymagał, aby oba dowody dotyczyły tej samej zamierzonej operacji. To rodzina **E** w taksonomii badania (powiązanie elementów systemu). Poprawka powiązała dowody wspólnym skrótem intencji transakcji. Raport potwierdza ją w commitach `095a366` i `f95260c`. [Veridise, §4.1.1, V-ARIA-VUL-001, s. 12–14 PDF](https://github.com/zksecurity/zkbugs/blob/a0eed744ba1a816acaa2fae597f4e79b4fd01aea/reports/documents/veridise-arianee.pdf)

Dzień publicznego ujawnienia — `UNVERIFIED`. Raport jest datowany na 17 lipca 2024 r. Faktyczne wykorzystanie i kwota zagrożonych środków — `UNVERIFIED`.

## Wyniki narzędzi

**TODO po niezależnej adjudykacji detekcji** — uzupełnić wyniki narzędzi i wyjaśnić na ich podstawie, dlaczego sprawdzenie zadanej własności wykryło albo pominęło defekt.
