# What the six Circom tool adapters check

The six adapters expose different kinds of evidence. A linter can flag a source location, a solver can compare two satisfying assignments, a verifier can fail to prove a property, and a fuzzer can find a counterexample during a bounded search. The same standardized finding label can represent any of these. The upstream links identify the revisions consulted. The installed binary and submodule revisions are **UNVERIFIED** from these six files.

**Output determinism** means that any two satisfying assignments with identical inputs have identical outputs. This allows internal signals to vary and permits an input to have no satisfying assignment. A circuit can also determine a unique output that differs from the intended output. [CIVER's definition of weak safety](https://github.com/costa-group/circom_civer/blob/af7d4ed0325e6f7743d8a1ac0e415d0c69b8aae8/README.md#L12-L15)

## Circomspect

**Proxy.** Does a static analysis pass recognize a source construct covered by one of its rules? For example, an unconstrained-division diagnostic flags a division assignment when the pass cannot find the expected nonzero check on its divisor. Other passes report code-quality issues such as excessive complexity. A finding identifies a rule and a location for review. [Upstream analysis passes](https://github.com/trailofbits/circomspect/blob/50010b623ed4f3bff9d1b0363cfe952385b47af3/doc/analysis_passes.md)

The adapter passes Circom source with `-l INFO -v`, admitting informational diagnostics. A successful parse with any recognized issue produces `BUGS_FOUND`, including for issues mapped to `WARNING`. A parsed code outside the adapter's table makes the analysis an error and suppresses uniform findings. See `zkhydra/tools/circomspect.py` lines 25–69, 149–158, 257–297 and 319–376. [Upstream CLI documentation](https://github.com/trailofbits/circomspect/blob/50010b623ed4f3bff9d1b0363cfe952385b47af3/README.md#L28-L44)

## circom_civer

**Proxy.** Can CIVER establish output determinism for each Circom component instance it analyzes? Its modular check can identify a component and its template parameters. Its conclusion concerns that component's interface. Establishing agreement with an intended mathematical function would require an appropriate specification. CIVER provides separate modes for tag specifications and pre/postconditions. [Upstream verification modes](https://github.com/costa-group/circom_civer/blob/af7d4ed0325e6f7743d8a1ac0e415d0c69b8aae8/README.md#L3-L15)

The adapter selects `--check_safety --verbose --verification_timeout 500000 --O0`. It emits a finding for each parsed component in the weak-safety violation section. In its uniform-result helper, an empty violation list yields `TIMEOUT` if the parsed timeout count is positive and `NO_BUGS` otherwise. This fallback requires no positive count of verified components. See `zkhydra/tools/circom_civer.py` lines 90–102, 144–199 and 216–245.

## ConsCS

**Proxy.** Do the R1CS inputs determine all designated outputs? The upstream solver tracks constrainedness per output. Its counterexample check fixes the input values from one solution and requires some output to differ in a second solution. Its verdict logic distinguishes an under-constrained output, an unresolved output, and a proof that all outputs are constrained. [ConsCS counterexample check](https://github.com/jinan789/ConsCS/blob/23ec8a84c21429daa8ba8d52b5caa94aebbba147/utils.py#L471-L536) and [verdict logic](https://github.com/jinan789/ConsCS/blob/23ec8a84c21429daa8ba8d52b5caa94aebbba147/utils.py#L2839-L2858)

The adapter supplies a precompiled R1CS, or compiles one in standalone analysis mode. It calls `analyze_circuit.py` with all three stages enabled (`111`) and a maximum BPG depth of 4. A sole `NOT SURE` verdict yields no uniform finding and `NO_BUGS`. The adapter also recognizes verdict text containing `OVER`. A general over-constraint check in the invoked solver is **UNVERIFIED**. See `zkhydra/tools/conscs.py` lines 159–213, 328–368 and 399–446. [Upstream argument definitions](https://github.com/jinan789/ConsCS/blob/23ec8a84c21429daa8ba8d52b5caa94aebbba147/README.md#L23-L33)

## EcneProject

**Proxy.** Can Ecne prove that the R1CS inputs uniquely determine the outputs? Ecne is a property verifier. Its authors explicitly distinguish an unsuccessful proof from evidence of multiple outputs. For example, a deterministic circuit can exceed the verifier's reasoning capabilities. The documented guarantee covers uniqueness, and a general bug-finding interpretation would exceed that scope. [Ecne's property and return contract](https://github.com/franklynwang/EcneProject/blob/25935352ca30705ad47363dcf200822635edc1c7/README.md#L5-L13)

The adapter passes the R1CS, a symbol table, and the name `circuit` to `Ecne.jl`, with no trusted-function argument. It converts the potential-unsoundness message into a circuit-level `Unsound-Constraint` finding, standardized as under-constrained. That finding records a proof failure. It contains neither an alternative satisfying assignment nor a signal location. The recognized soundness message records a successful proof without trusted functions. See `zkhydra/tools/ecneproject.py` lines 26–29, 118–132, 162–179, 215–232 and 262–281.

## Picus

**Proxy.** Can two satisfying assignments agree on the inputs and differ on an output? Picus checks uniqueness. The upstream CLI defaults to weak safety and enables strong safety only on request. The adapter runs `run-picus` with one path, preferring a supplied R1CS and otherwise passing the Circom source. [Picus property](https://github.com/Veridise/Picus/blob/138b151d3a388e5b6c040c163e0a1db04f2ceda6/README.md#L6-L10) and [CLI options](https://github.com/Veridise/Picus/blob/138b151d3a388e5b6c040c163e0a1db04f2ceda6/README.md#L108-L123)

The adapter extracts the common inputs and the two output assignments, stops at the internal-variable section, and emits one finding per parsed output whose values differ. An under-constrained verdict alone sets `BUGS_FOUND`, even if the parser extracts no differing output. An indeterminate verdict maps to `ERROR`. See `zkhydra/tools/picus.py` lines 96–116, 145–216, 218–229 and 255–287.

## zkFuzz

**Proxy.** Can the search find a discrepancy between the circuit's witness computation and its constraints? The authors call the property *trace–constraint consistency*. Their fuzzer varies inputs and mutates computational logic to look for evidence that the constraints accept an inconsistent witness or reject a valid one. Its evidence is a discovered counterexample. An unsuccessful search establishes only that the search found none. [Authors' description of the property and method](https://github.com/Koukyosyumei/zkFuzz/blob/c58639d18bd5d3bf9a883eec25513c3f9e830d4a/README.md#L395-L405)

The adapter runs `zkfuzz` on Circom source and forwards library paths. It sets the compiler prime for a non-default field and the debug prime for Goldilocks. It leaves the search mode at the tool default, documented at the cited upstream revision as `ga`. After a recognized successful completion, the parser records the reported counterexample type and, if available, its signal, expected value and assignments. Unrecognized counterexample types fall back to under-constrained. A timeout and a completed search that found no counterexample have distinct statuses. See `zkhydra/tools/zkfuzz.py` lines 76–85, 105–162 and 190–237. [Upstream CLI defaults](https://github.com/Koukyosyumei/zkFuzz/blob/c58639d18bd5d3bf9a883eec25513c3f9e830d4a/README.md#L55-L72)
