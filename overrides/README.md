# Manual overrides

Corrections to the symbol data that a person has reviewed. They beat model output (design
rule 10, [ADR 0021](../docs/adr/0021-manual-overrides.md)). Each one is a TOML file in this
folder, added through a pull request.

The pipeline copies them into every release's `overrides` table. The CLI, `explain`, the
explorer and the Hugging Face export then apply each one over its record. The record as the
pipeline built it stays in the release, so removing a file undoes the correction in the next
release.

## A file

One file per vulnerability and package. Name it after both, for example
`pyyaml-cve-2020-14343.toml`.

```toml
vulnerability = "CVE-2020-14343"   # any of its IDs: GHSA, PYSEC, CVE
package = "PyYAML"                 # any spelling; compared as its PEP 503 name
mode = "add"                       # add | replace
symbols = ["yaml.constructor:FullConstructor.construct_python_object_apply"]
entry_points = ["yaml.full_load"]
reason = "full_load reaches the constructors the fix re-registers."
reviewed_by = "your-github-name"
reviewed_on = 2026-12-12
issue = 123                        # optional: the report it answers
```

- **`add`** adds symbols and entry points to the existing record, so it can only raise an
  alert.
- **`replace`** gives the complete symbol data. The record's symbols and entry points become
  exactly these. A vulnerability with no record (its fix is not on GitHub, say) gets one. If
  the database does not know the package's import names, give them as
  `import_roots = ["yaml"]`.
- **Symbols** are written `module:Qualified.name`, with the module the definition is in and
  its name inside that module, such as `yaml.constructor:FullConstructor`. **Entry points**
  are dotted names a user's code can reference, such as `yaml.full_load`. Every name must be
  under one of the package's import names.
- A record with an override is always low confidence: it can mark an alert CALLED, never
  IMPORTED, NOT CALLED. Its tier reason starts with `override (...)` and names the reviewer.

## Checking files

```bash
uv run python -m patchsight.pipeline overrides <database.sqlite>
```

This checks every file against the database and stores the overrides in it. It refuses,
and writes nothing, if any file has a problem: an unknown ID or key, an `add` with no record
to add to, a name outside the package's import names, a second file for the same record, or
no reason or reviewer. The release gate fails if an override no longer applies.

## From a report to an override

Most overrides start as a [wrong symbol data](https://github.com/professor3333/PatchSight/issues/new?template=wrong_symbols.yml)
report, often drafted by `patchsight report <advisory-id>`.

1. **Check the claim** against the fix commit and an affected release, not against the
   database or a model's answer.
2. **Write the file** from the report's correction field. Add `reason`, `reviewed_by`,
   `reviewed_on` and `issue` (the report's number).
3. **Run `overrides`** on a copy of the current release to see that the file applies, then
   open a pull request that closes the report. The next nightly release carries it.
