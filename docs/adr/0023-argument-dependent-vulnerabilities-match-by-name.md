# ADR 0023: A vulnerability that depends on its arguments is matched by name

- **Status:** accepted
- **Date:** 2026-12-12

## Context

Some vulnerable functions are dangerous only with certain arguments. The proposal's example is `yaml.load`, which is unsafe with a full or unsafe `Loader` and safe with `SafeLoader`. It left open how to represent this (open question 3) and asked for an ADR. Until then the rule was to match the bare name, which gives CALLED.

Three ways were possible:

1. **Store the conditions and let the scanner lower the verdict** when a call passes a safe literal argument. The conditions would come from the model reading advisory text and diffs. Attackers can write that text. The injection suite showed both model families agreeing on a decoy planted in the advisory (E8, [ADR 0008](0008-withhold-high-confidence.md)). A planted "safe when called with X" would then turn a real alert quiet. That breaks design rule 3: fail towards noise, never towards silence.
2. **Store the conditions and only annotate the alert,** for example "passes `Loader=yaml.SafeLoader`", with the verdict and rank unchanged. This cannot hide anything. But it needs a new field in the extraction schema, a prompt change with its own evaluation, and a way to check that each argument name exists at the vulnerable version (rule 5).
3. **Keep matching by name.**

## Decision

**A vulnerability that depends on its arguments is matched by name.** A reference to the function gives CALLED whatever arguments the call passes. Arguments in the user's code are never read for a verdict.

- **Conditions stay text.** The model's rationale for a symbol can say "only with an unsafe `Loader`", and the gold set records them as notes (labelling guideline, rule 5). Neither is data a verdict depends on.
- **Inside the package, arguments are already followed where it is safe.** The callers step's argument rule ([ADR 0017](0017-stored-callers-mark-an-alert-called.md)) skips a function that names a definition only as a parameter's default when it is called with that parameter set. So `yaml.safe_load`, which passes `SafeLoader` to `load`, is not a caller of `FullLoader`. That rule only decides whether a stored caller *raises* an alert; it never lowers one.
- **Option 2 is the one to build if a measured need appears.** That means alerts shown to be noise of this kind, from `patchsight report` issues or from the panel, in numbers worth the schema and prompt change. Option 1 is not taken while records come from model output. A rule that lowers a verdict needs the evidence [ADR 0008](0008-withhold-high-confidence.md) asks of the high tier.

## Evidence

- **On the 20-project panel this noise does not show.** Every project pins PyYAML 6.0.x, which no PyYAML advisory affects, so there are no PyYAML alerts to inspect (db-2026.12.11).
- **The cost, shown directly:** a project on PyYAML 5.3.1 that calls `yaml.load(text, Loader=yaml.SafeLoader)` gets CALLED for CVE-2020-14343, through `yaml.load -> yaml.loader.FullLoader -> yaml.constructor.FullConstructor` (db-2026.12.11, current main). The alert is noise. A person reading it sees the call and the path, and decides.

## Consequences

- Alerts for argument-dependent vulnerabilities rank as CALLED even when the call is safe. The README's limitations and the model card say so.
- No schema, prompt or scanner change. The decision is revisited only with the measurement above.
