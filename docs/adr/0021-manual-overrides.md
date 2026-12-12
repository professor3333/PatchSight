# ADR 0021: Manual overrides, applied over the records

- **Status:** accepted
- **Date:** 2026-12-12

## Context

Design rule 10 says manual overrides always beat model output, and the proposal's feedback loop turns a confirmed `patchsight report` into a database override. The schema allows `source = 'override'`, but nothing in the pipeline wrote one, so a person who found wrong symbol data had no way to correct it short of changing the extractor.

Two kinds of correction are needed:

- **Something is missing.** The vulnerable function is not among the record's symbols or entry points, or the vulnerability has no record at all. PyYAML's CVE-2020-14343 was one: its fix only edits module-level registration calls, and `yaml.full_load` is how users reach the code.
- **Something is wrong.** The record names definitions that do not carry the flaw, so the scanner raises alerts on code that never reaches it.

There were two ways to store an override:

1. **Write it into the record,** as the last step of each build. Every CLI version would see it. But the record before the override would be lost. Removing or changing an override would then need the earlier record kept somewhere, and every later step (an incremental update, a merge of model picks) would have to know not to rebuild over it.
2. **Keep it apart and apply it when the record is read.** The record stays exactly as the pipeline built it, so removing or changing an override takes effect with the next release and no step has to special-case it. Readers older than this decision ignore the table and see the records without overrides.

## Decision

**Overrides live in `overrides/` as reviewed TOML files, are copied into an `overrides` table in every release, and are applied over the record wherever a scan reads it.** The stored record is never changed by them.

- **One file per vulnerability and package,** added through a pull request like gold-set labels (design rule 9). Each file names:
  - the vulnerability (any of its IDs) and the package;
  - the mode;
  - symbols written `module:Qualified.name`, and entry points as dotted names;
  - the reason, who reviewed it and when, and the issue it answers, if any.
- **Two modes:**
  - `replace` gives the complete symbol data. The record's symbols and entry points become exactly the override's. A vulnerability without a record gets one, so an override can cover a fix that is not on GitHub. The model's evidence is kept only for symbols the override keeps, and the record no longer names a model, because no model chose the set.
  - `add` adds symbols and entry points to an existing record, so it can only raise an alert.
- **An override never makes a record high confidence.** The result is low confidence, so it can mark an alert CALLED but never IMPORTED, NOT CALLED. ADR 0008 withholds the high tier, and a rule that lifts it has to say what an override means for it.
- **The pipeline command `overrides <db>`** reads the files, resolves each vulnerability through the database's aliases, and writes the table. It refuses, and writes nothing for, a file with an unknown ID or key, an `add` with no record to add to, a symbol not written `module:Qualified.name`, a name outside the package's import names, a second file for the same record, or a file that does not say why and who reviewed it. The nightly runs it after `import-names`, so the callers step and the gate see the result. Every command that rewrites a database carries the table forward.
- **Every reader applies the override in the same place:** `SymbolDatabase.effective_record`. That covers the scan, `explain`, `vex`, the reachability fixtures, the explorer and the Hugging Face export. The callers step computes callers for the record as overridden, and the scanner uses stored callers only while their digest matches it, so a changed override never shows a stale call path.
- **The gate checks that every override still applies:** its vulnerability is in the ledger, and an `add` override has a record to add to.

## Consequences

- A correction reaches users with the next release after its pull request merges, and leaves the moment its file is removed.
- CLI versions released before this decision ignore overrides. Release notes say which version honours them. For an overridden record they also skip its stored callers, which were computed for the overridden symbols. That loses only a possible CALLED and never hides an alert; it is checked on a copy of db-2026.12.11 with PatchSight 0.11.1, which reported "callers: stored for other symbols than these".
- **The nightly publishes a changed override on a quiet night.** `overrides-changed` compares the files' SHA-256s with those the current release stores, and a difference counts as a change. When nothing differs, `overrides` writes nothing.
- **Also shown with the override applied:** the Hugging Face `records.jsonl` and the explorer. `db-diff` still compares the records as built, because it reviews a model or prompt change.
- Overrides are not model output, so the extraction metrics never count them. A record's tier reason starts with `override (...)` and names the reviewer, so `explain` shows who decided.
