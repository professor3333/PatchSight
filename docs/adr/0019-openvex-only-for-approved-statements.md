# ADR 0019: OpenVEX only for statements a person approved

- **Status:** accepted
- **Date:** 2026-11-30

## Context

A VEX document tells others whether a product is affected by a vulnerability in one of its components. Its readers act on it: a `not_affected` statement makes their scanners stop reporting the vulnerability for that product. A wrong one hides a real vulnerability, which is the failure design rule 3 exists to prevent, so the proposal asks for VEX to be written only after explicit human approval (rule 9), with `vulnerable_code_not_in_execute_path` as the justification it has in mind.

PatchSight's verdicts cannot carry such a claim on their own:

- **"Not called" is never given today.** High-confidence records are withheld ([ADR 0008](0008-withhold-high-confidence.md)), so the scanner says CALLED, NOT_IMPORTED or UNKNOWN, and never IMPORTED_NOT_CALLED.
- **Even then it is a static claim.** It covers only direct use the scanner can resolve, while VEX speaks about the product.
- **NOT_IMPORTED means transitive only, not absent.** Another dependency may still call the code.

So a person has to decide each statement. The tool's job is to make that decision explicit, check it against what the scan sees, and write it in the standard form.

## Decision

**`patchsight vex <path> --approvals <file>` writes an OpenVEX 0.2.0 document holding exactly the statements the approvals file lists, after checking each against a fresh scan.** Without an approvals file it writes nothing.

- **The approvals file** (TOML, kept in the user's repository) names the product and the document's author. It has one entry per statement:
  - the vulnerability (any of its IDs), the package and the version;
  - the status: `not_affected`, `affected` or `under_investigation`;
  - for `not_affected`, a justification from OpenVEX's list and an impact statement in the person's words;
  - for `affected`, an action statement;
  - who approved it and on what date.
- **Each statement is checked against the scan.**
  - The alert must exist for that package and version in the scanned lockfile. A statement for a version no longer pinned is stale.
  - A `not_affected` statement is refused for an alert the scan marks CALLED. The scan sees a reference into the vulnerable code, so the statement contradicts the evidence. If the scan is wrong, the fix is to correct the data (`patchsight report`), not to override it in a VEX document.
- **All or nothing.** If any statement is invalid, stale or contradicted, the command lists every problem, writes no document, and exits 2. A partial document would look complete to its readers.
- **Only approved statements are written.** Alerts without an approval are left out, not reported as affected or under investigation, because nobody decided them.
- **Each statement records the evidence it was checked against:** the scan's verdict and reason, the database version, and who approved it when.
- **The document is reproducible.** Its `@id` is a UUID derived from its statements, so the same approvals and the same scan give the same document. Only the issue `timestamp` changes, and it can be fixed with `--timestamp`.
- **It is on the scan path.** It reads the database and the code locally, sends nothing anywhere beyond the scan's own OSV query, and imports nothing from the pipeline (rule 1).

## Evidence

Checked end to end on 2026-11-30 with the PyYAML 5.3.1 demo project (`yaml.full_load`) and a statement naming the vulnerability by its CVE, CVE-2020-14343:

- **With the published db-2026.11.27,** which stores no callers, the scan says UNKNOWN. The statement is written, under the advisory's GHSA ID, with the PYSEC ID and the CVE as aliases. The CVE comes from the database's aliases: the scan's alert carries only the IDs OSV returned.
- **The document validates** against OpenVEX's published JSON schema for 0.2.0 (`openvex_json_schema.json` from the openvex/spec repository, checked with jsonschema 4.23.0). The schema is not vendored. Since 2026-12-06, CI checks every document against it (amendment below).
- **With a database that stores callers,** the scan says CALLED through `yaml.full_load`, and the same statement is refused. No document is written, and the command exits 2.

## Consequences

- **The person, not the tool, makes each claim.** PatchSight checks the claims for consistency with its evidence and refuses the contradictions it can see. It cannot check that an impact statement is true.
- **A CALLED alert cannot be declared not affected through PatchSight,** even when its person is sure. That is deliberate, at the cost of a detour through `patchsight report`.
- **Approvals go stale when the lockfile changes,** and the command then refuses until they are updated. That is the point: a VEX statement is about a version.
- **The document lists products and subcomponents by package URL** (`pkg:pypi/<name>@<version>`, the name normalised as PEP 503 does). The product's identifier is whatever the approvals file gives, typically a package URL or a repository URL.

## Amendment, 2026-12-06: one statement per alert, and the schema in CI

**The schema check found a document the command should not write.** CI now fetches OpenVEX's schema, pinned by commit and SHA-256 in `manifests/output-schemas.json`, and a property test checks every document `vex` builds from generated approvals against it. Its first run found that two statements about the same alert gave two identical statements, which the schema refuses (`statements` holds unique items). Two statements about one alert with different statuses gave a document that passed the schema but contradicted itself.

**Decision: one statement per alert.** A statement about an alert that an earlier statement already covers is refused, whichever of the alert's IDs it names, and, all or nothing, no document is written. The message names both statements, so the person keeps the one they mean.

The same CI step validates `scan --format sarif` against OASIS's SARIF 2.1.0 schema. That check found nothing.
