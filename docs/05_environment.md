# Środowisko i pochodzenie — etap 0

## Dowody przebiegu

Kanoniczne `output/circom-security-{direct,original}-20261206T013713Z/summary.json` podają identyczny git `2c632bd2075f5da0add93a98044295eadf9816ee`, obraz `sha256:2a439a6a810a6ee01726ae10410cf96b97bfc79e8250b00d055a9d4fd9b3cd79`, SHA-256 manifestu `21092785b36fa7c320a46b459379891e2e633b8300c0203860488a5c99441e6d`, timeout 600 s i 2 jobs. Narzędzia: circomspect, circom_civer, conscS, EcneProject, Picus i zkFuzz. Ścieżka manifestu `/zkhydra/corpora/circom-security/manifest.toml` to ścieżka kontenera; źródłowy manifest hosta ma ten sam hash. `random_seed` jest null; rzeczywiste ziarna nie są znane.

Metadane obu summary zapisują: Circom 2.2.3, circom_civer jako `circom compiler 2.1.6`, zkFuzz 2.2.1, Julia 1.13.4, Z3 4.16.0 oraz cvc5 `1.4.3.dev+main@b1da638`. Circomspect jest null; wersje conscS, EcneProject i Picus nie są tam podane. Numer zgłaszany przez circom_civer identyfikuje kompilator z jego interfejsu i nie musi być wersją samego analizatora.

## Lokalna inspekcja obrazu

Odczyt lokalnego Docker image inspect dla tego ID potwierdził tag `zkhydra:local`, Linux arm64, datę utworzenia `2026-12-03T23:26:07.782060004Z`, katalog `/zkhydra` i etykietę Compose 2.39.4. Jednorazowe uruchomienie tego obrazu bez montowania danych, wyłącznie do odczytu wersji, zgłosiło Circom 2.2.3, `civer_circom` 2.1.6, Julia 1.13.4, Python 3.12.3, uv 0.13.12 i cvc5 `1.4.3.dev+main@b1da638`. `circomspect --version` nie jest obsługiwane. W obrazie checkouty Picus, EcneProject i ConsCS wskazują odpowiednio `138b151d3a388e5b6c040c163e0a1db04f2ceda6`, `25935352ca30705ad47363dcf200822635edc1c7` i `23ec8a84c21429daa8ba8d52b5caa94aebbba147`; są to aktualne odczyty z obrazu, nie osobny dowód wykonania konkretnej rewizji dla każdej jednostki. zkFuzz w summary ma wersję 2.2.1; ta inspekcja nie ustaliła jej niezależnie.

**Wyjaśnienie rozbieżności Z3:** w czystej powłoce dokładnie tego obrazu `command -v z3` i `which -a z3` wskazują `/usr/local/bin/z3` 4.13.0; `/usr/bin/z3` nie istnieje. Także zwykła powłoka uruchomiona przez oba pliki Compose wskazała 4.13.0. Natomiast `uv run --no-sync python` w tym samym obrazie dodaje `/zkhydra/.venv/bin` na początek PATH: `shutil.which("z3")` wskazuje `/zkhydra/.venv/bin/z3`, który zwraca 4.16.0. Skrypt benchmarku uruchamia program przez `uv run python`, a `_runtime_versions()` wywołuje `z3 --version` przez PATH. Jest to więc wyjaśniona różnica PATH, zgodna z summary, a nie wykazana niezgodność obrazu czy błąd summary. Nie dowodzi to wersji użytej wewnętrznie przez każde narzędzie, które może mieć własną ścieżkę lub bibliotekę.

## Definicja i ograniczenia odtwarzalności

W `2c632bd` Dockerfile używa `ubuntu:24.04`, buduje Z3 z taga `z3-4.13.0`, ale m.in. circom, circom_civer, circomspect, zkFuzz i cvc5 klonuje bez przypięcia commita; pakiety systemowe, Rust, Julia i npm także mogą się zmienić. Niektóre instalacje runtime ignorują błędy. Odtworzenie obrazu z Dockerfile dzisiaj nie gwarantuje identycznych binariów. `docker-compose.yml` domyślnie wskazuje `ghcr.io/zksecurity/zkhydra:latest`, natomiast `docker-compose.local.yml` buduje i wskazuje `zkhydra:local`; tożsamość konkretnego obrazu wynika z summary, nie z samego taga.

SHA-256 plików definicji w tej rewizji: `Dockerfile` `d93c076b89e3676c740f6efd51d5458b44a5cee98e16b7241b6d0c2b2fea8b9e`, `docker-compose.yml` `4186dfae9cb593a9f4d298ef459fc61906e71e7bb4f156c24589ca1296c5731c`, `docker-compose.local.yml` `d7ffe955569dda070a73feb6596f2f58eff64d6b6d86f62db41f5f943b542a37`, `uv.lock` `5a098167e80a4e81e1b6bc0b524528dd3ec91d317e5b3d48a97e029c271a0df9`. Lockfile opisuje rozwiązywanie zależności Pythona, ale nie pinuje wszystkich zewnętrznych binariów i źródeł.

Zagrożenia dla porównań obejmują różne profile i wersje kompilatora, timeout i błędy kompilacji, zakres wrapperów, niezapisane ziarna oraz nieznane wersje części narzędzi i runtime mounty. Wynik short-circuit nie jest wynikiem negatywnym analizatora. Dostępność poprawionych wersji i równoważność źródeł nadal są niezweryfikowane. Nie wyciągano wniosków o klasach ani nie przeglądano ustaleń narzędzi.
