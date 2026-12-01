# PyPI regression set (v1)

`cases.json` pins the output of PatchSight's Python extraction path for 50 PyPI
vulnerabilities, so that a change to validation, the second try with fewer candidates,
evidence, symbol naming, entry-point qualification or the record merge cannot alter results
unnoticed. CI replays it on every push and pull request, offline and with no model call
(`python -m patchsight.pipeline regression-check`).

## Contents

For each vulnerability, chosen by `regression-freeze` (seed 20261120) from the answers of
backfill shards 1 to 3:

- the rendered prompt's **metadata**: candidate IDs, file paths, names, hunk IDs and hunk line
  ranges, and whether the prompt was truncated. The prompt's messages are not stored, because
  they contain the advisory text and the fix diffs;
- the names defined in the changed files that a proposed entry point can resolve to, and the
  files that define them;
- the model's **recorded answers**, in order (`null` where the provider rejected one). When a
  prompt got no valid answer and the run tried once more with fewer candidates
  (`budget.output_cap = "retry"`), the answers to both prompts are kept, and so is the second
  prompt's metadata (`retry_prompt`);
- the vulnerability's fallback records: package, symbol names, paths and commit SHAs;
- the **expected output**: status, calls, vulnerable symbols, entry points, evidence, the merge
  outcome and the resulting records.

The cases are stratified so that every path of the extraction loop is covered: 5 dead letters,
the one repaired answer, 8 truncated prompts, 10 answers with entry points, 6 fixes spanning
several packages or commits, and 20 ordinary answers. A stratum says why a case was chosen,
in the runs it was drawn from: under the retry, 3 of the 5 dead letters are answered by the
second try and 2, with a single candidate each, stay dead letters.

The replay asks the live code whether to make the second try. A set frozen before the retry,
or a smaller candidate limit than the recorded second prompt holds, is reported as a `retry`
difference rather than replayed differently.

No source code is included. The file's SHA-256 is pinned in
`src/patchsight/pipeline/benchmarks/pypi_regression.py` and in `manifests/eval-sets.json`:
re-freezing changes both on purpose (`eval-sets --repin pypi-regression-v1`), in a commit that
says why. A deliberate change to what the loop outputs, such as a validation setting, is
re-pinned with `regression-freeze --keep-cases` from runs made under the new configuration:
the cases stay the same, because new entry points would move some runs to another stratum and
redraw the sample.

## What it does not check

How prompts are rendered (that needs the diffs), and how good the model is. Extraction quality is
measured on the Dunlap benchmark and the Go temporal holdout.

## Sources and licences

- **Advisories:** the OSV PyPI dump (snapshot in `manifests/snapshot.json`), with content from the
  GitHub Advisory Database and the PyPA Advisory Database, both CC BY 4.0. Only identifiers,
  package names and derived symbol data are stored here; no advisory text.
- **Answers:** `ggml-org/Qwen3.8-27B-GGUF@c1869413` (Q4_K_M, Apache 2.0) on Kaggle, prompt
  `extract-v1`.
- **Changes made:** fix commits were located from the advisories' references, mapped to the
  Python definitions they change, and offered to the model as numbered candidates; the records
  are PatchSight's derived symbol data, released under CC BY 4.0 like the database.
