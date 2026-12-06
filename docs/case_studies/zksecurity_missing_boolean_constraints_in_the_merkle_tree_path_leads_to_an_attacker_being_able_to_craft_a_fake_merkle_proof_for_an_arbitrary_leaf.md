# Self — weryfikacja przynależności w drzewie Merkle’a

## Ustalenie audytu

Self wykorzystuje dowody przynależności do drzew Merkle’a m.in. do sprawdzania certyfikatów związanych z dokumentami tożsamości. W audycie obsługi europejskich dokumentów zkSecurity nadało ustaleniu #02 ważność **High**. Wadliwy obwód mógł zaakceptować twierdzenie o przynależności liścia spoza drzewa, co podważało m.in. weryfikację przynależności certyfikatów CSCA i DSC do odpowiadających im drzew. [zkSecurity, *Audit of Self EU ID cards*, zakres audytu i ustalenie #02, s. 2, 18–19 PDF](https://github.com/zksecurity/zkbugs/blob/a0eed744ba1a816acaa2fae597f4e79b4fd01aea/reports/documents/zksecurity-celo-self-audit-2.pdf)

## Przyczyna i rodzina

W obwodzie `BinaryMerkleRoot` selektory ścieżki miały reprezentować dwie możliwe strony rozgałęzienia. Obwód nie wymuszał ich binarności, więc jego relacja dopuszczała wartości spoza zamierzonej dziedziny. To rodzina **A** w taksonomii badania (niedostateczne ograniczenia). Audyt zalecił wymuszenie binarności selektorów. [zkSecurity, ustalenie #02, s. 18–19 PDF](https://github.com/zksecurity/zkbugs/blob/a0eed744ba1a816acaa2fae597f4e79b4fd01aea/reports/documents/zksecurity-celo-self-audit-2.pdf)

Dzień publicznego ujawnienia — `UNVERIFIED`. Raport jest datowany na 17 czerwca 2025 r. Faktyczne wykorzystanie i kwota zagrożonych środków — `UNVERIFIED`.

## Wyniki narzędzi

**TODO po niezależnej adjudykacji detekcji** — uzupełnić wyniki narzędzi i wyjaśnić na ich podstawie, dlaczego sprawdzenie zadanej własności wykryło albo pominęło defekt.
