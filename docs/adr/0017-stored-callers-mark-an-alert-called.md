# ADR 0017: A reference to a stored caller marks an alert CALLED

- **Status:** accepted
- **Date:** 2026-11-28

## Context

A record lists the definitions a fix changed. Every published record is low confidence ([ADR 0008](0008-withhold-high-confidence.md)), so it lists all of them. Users rarely call those definitions directly. They call the package's public functions, which reach the changed code without changing themselves.

- CVE-2020-14343 is the standard case. Its fix changes PyYAML's `FullConstructor`, while users call `yaml.full_load` or `yaml.load`.
- On db-2026.11.27 a project that calls `yaml.full_load` on PyYAML 5.3.1 gets UNKNOWN ("symbol data is low confidence"), though it uses the vulnerable code in the most direct way there is.
- Model entry points cover some of these cases, but only when the model offered the name and it passed validation.

The callers step (#165 to #168, `pipeline/callers.py`) stores, for each record, the definitions of the package that reach its symbols through references a reader of the source can resolve (`pipeline/callgraph.py`). They are read from the newest release the advisories call affected. Each caller carries the next definition on one path towards a symbol. A record with more than 500 callers keeps none.

## Decision

**When no reference matches a vulnerable symbol or entry point, a reference that matches one of the record's stored callers gives CALLED** (rule 2a in `scan/verdicts.py`).

- **The graph behind the callers claims only likely calls.** Two choices make it so:
  - An unknown receiver `x.m` is linked only to the one package class that defines `m`, and never for a builtin type's method name. This was #164.
  - `self.m` is the method an instance of that very class runs, its own or the nearest ancestor's, and never a subclass's override. A base method calling `self.process_response()` runs a subclass's override only for an instance of that subclass, and a user's own subclass replaces it. `callgraph.build(overrides=True)` keeps the wider graph for measuring what static analysis could miss.
- **Each stored entry records the graph revision it was computed with** (`callgraph.REVISION`, now 2). An entry from another revision is computed again, never reused.
- **Matching** (superseded the same day for callers: see [the amendment](#amendment-2026-11-28-the-packages-own-names)) is the rule that matches symbols, unchanged:
  - the same name;
  - the containing class or module;
  - a name inside it;
  - a re-export: the same package and final name. For a dunder, the class must agree too ([ADR 0015](0015-a-dunder-name-alone-is-not-a-re-export.md)).

  Callers are definition names such as `requests.api.get`, while users write the names packages re-export, such as `requests.get`. So the re-export rule is needed here as much as for symbols. `NameIndex` applies the rule to hundreds of callers at once, and a property test checks that it agrees with `matches` name by name.
- **Evidence:**
  - The reason names the reference and the release the callers were read from.
  - The alert's new `path` field runs from the caller matched to a vulnerable symbol, such as `yaml.full_load -> yaml.loader.FullLoader -> yaml.constructor.FullConstructor`.
  - The text report prints the path on its own line, the markdown report names the symbol it reaches, and SARIF carries the path in the message and as the `callPath` property.
  - When several references match, the path shown starts at the closest match: the same name, then a member, then a name inside it, then a re-export, which a plain collision of names can also give. Ties go to the shortest path, which rests on the fewest links, and then to the first reference in the code.
- **When callers count:** only with status `ok`, and only while they were computed for the record's current symbols. The pipeline and the scanner compute the same digest of the symbol names (`db.symbols_digest`). Stale callers, or callers that could not be computed, change nothing.
- **They only raise.** A caller can turn an alert into CALLED and nothing else. Without a match, the verdict is what it would have been without callers. A test checks this on every combination of a set of references, so design rule 3 holds.
- **`patchsight explain`** says how many callers a record has and the release they were read from, and names a few, public ones first. If there are none, it says why.

## Evidence

Measured on a shadow copy of db-2026.11.27 with callers stored, against db-2026.11.27 itself.

**The stored callers.**
- The step read 2,226 release files from the cache in 18 minutes with 4 workers.
- 2,280 of 3,814 records have callers: 85,105 in all, a median of 6 per record, p90 88.
- 85 records have more than 500 and keep none.
- The others have none for these reasons: the symbols are not in the release read (418), no affected release has files (220), no file under 50 MB (155), no Python source (93), not on PyPI (7).
- The database grows from 17.0 MB to 38.2 MB, and the gzip asset from 4.3 MB to 8.2 MB.

**Reachability fixtures** ([before](../reports/reachability-fixtures-db-2026.11.27.md), [after](../reports/reachability-fixtures-db-2026.11.27-shadow-callers.md)):
- 0 false suppressions in both.
- Programs given the verdict the rules expect rise from 22 to 31 of 58.
- The 9 that change all go from UNKNOWN to CALLED, and each is labelled CALLED:
  - five PyYAML programs that call it: `yaml.full_load`, `yaml.load` with an aliased loader, `getattr` with a constant name, and two re-exports;
  - a PyYAML program that uses the loader only in an annotation, which the rules count as a reference;
  - the werkzeug, requests and paramiko programs.

**Repository panel** ([before](../reports/panel-db-2026.11.27.md), [after](../reports/panel-db-2026.11.27-shadow-callers.md)):
- **CALLED rises from 163 to 428 of 3,545 alerts.** All 265 changes are from UNKNOWN, and no other verdict moves.
- By package: aiohttp 39, Django 38, GitPython 37, requests 27, PyJWT 27, pypdf 16, sqlparse 14, Pillow 9, urllib3 9, tornado 8, and 41 across 13 others.
- The closest match behind each new alert: the caller's own name 70, a member of a referenced class or module 37, and a re-export alone 158.
- Scan time for the 5 repositories with 200 or more dependencies stays within run-to-run variation: p50 1.94 → 2.10 s, p95 6.86 → 5.74 s.

**A sample of 40 new alerts** (seed 20261128). Each path was read against the package's code. This is design data, not a labelled evaluation.

| Verdict | Alerts |
|---|---:|
| Genuine: the project uses a caller and the path is real | 35 (Wilson 74–95%) |
| Doubtful: the only match is a reference to `PIL.Image.Image`, whose private method is the caller | 2 |
| False: `default_storage.save` matched an unrelated `save` (2); a `requests` exception class whose constructor the graph links to `Session.request` through an attribute named `request` (1) | 3 |

- The shown path is real in 30 of the 40.
- In 3 more, the first link names a sibling of the method the package binds. For example, `jwt.decode`, which is `PyJWT.decode`, starts at `PyJWS.decode`.

**What following overrides did.** The first version of this change kept the wider graph that follows overrides.
- On it, CALLED rose to 546.
- Its paths included `MiddlewareMixin.__acall__ -> UpdateCacheMiddleware.process_response` for any Django middleware.
- They also included `Image.new -> … -> TiffImageFile.load_end` for a new image.
- Rebuilding those 383 alerts' graphs without overrides kept 240.
- Also dropping unknown-receiver links kept 221. The 19 that this dropped were mostly genuine (sqlparse's lexer, tornado's body parsing, aiohttp's response parser), so unknown receivers stay as #164 left them.

**A narrower re-export rule, measured and not taken.** Packages re-export functions and classes, not methods, so a re-export of a method could be required to name its class too (`git.Repo.clone_from`). Simulated on the 265 alerts:
- Strictly, the rule loses 32 alerts, nearly all genuine `jwt.decode` uses. `jwt.decode` is a module-level name bound to a method of a module-level instance, which the graph does not hold.
- Exempting two-part names like `jwt.decode`, it loses 7: 2 Django collisions, and 5 genuine or dispatch uses (snowflake's `connect` alias, authlib, dnspython).

The rule would also need each caller's kind stored. The better fix is the follow-up below.

## Consequences

- **More alerts carry their real priority.** An alert whose project calls the vulnerable code through the package's public functions now comes first, with the path that shows why. Before, it had UNKNOWN.
- **Some new CALLED alerts are noise:** 3 to 5 in the sample of 40.
  - **Collisions of names under the re-export rule,** such as `default_storage.save` against `LayerMapping.save` or `django.db.backends.postgresql.base.DatabaseWrapper` against GeoDjango's MySQL one.
  - **The graph does not see arguments.** `yaml.load(f, Loader=yaml.SafeLoader)` is CALLED, because `yaml.load` reaches `FullConstructor` with its default loader. This is how the scanner already treats vulnerabilities that depend on arguments: it matches the bare name ([ADR 0023](0023-argument-dependent-vulnerabilities-match-by-name.md)).
  - **The callers come from one affected release,** not necessarily the user's version. A path can differ at that version, which again errs towards noise.
- **What it misses changes nothing.** These are not followed:
  - dispatch through registries and plugins (`Image.open` choosing a decoder);
  - callbacks another package calls;
  - names computed at run time;
  - a subclass's override.

  Nor does it match a reference to a re-exported class against callers that are its methods: `urllib3.PoolManager` does not match `urllib3.poolmanager.PoolManager.urlopen`. Symbols have the same gap. An alert these would have raised keeps its verdict.
- **Follow-up: store real re-exports** (done the same day: see the amendment). The callers step already resolves each package's imports, re-exports and star imports. Storing the public names a caller is reachable by would make a name-based re-export guess unnecessary for callers, removing the collisions and the re-exported class gap together. That covers `requests.get` for `requests.api.get`, and module-level aliases such as `jwt.decode`. It is the source-reading approach #141 proposed for symbols.
- **Users see this only once a published database stores callers.** The nightly's database rewrites (`update-db`, `merge-llm`, `import-names`) did not carry the tables. That was done after the 14-night count, as the second amendment below records. The published CLI 0.9.0 reads a database with the tables normally and ignores them.
- **Not decided here:** using callers to *lower* an alert. "No stored caller is referenced" would be part of a rule for IMPORTED_NOT_CALLED, which is the lifting of ADR 0008 (#162). That needs the wider graph (`overrides=True`, unknown receivers to every method), its own rule chosen on design data, and one evaluation on unseen data.

## Amendment, 2026-11-28: the package's own names

This is the follow-up named above, done the same day.

**Decision.**
- **The call graph records the names a package binds to its definitions** (`Graph.names`):
  - what each package `__init__` imports or star-imports, which are its re-exports;
  - the methods of the instances an `__init__` creates;
  - module-level aliases in any module.

  Private names and a plain module's imports, which it makes for its own use, are left out.
- **It also resolves three kinds of assignment, in calls as in names** (revision 4):
  - module-level aliases (`connect = Connect`, `decode = _jwt_global_obj.decode`);
  - module-level instances (`_jwt_global_obj = PyJWT()`);
  - instance attributes assigned a package class (`self._jws = PyJWS(...)`).

  Before, `jwt.decode` resolved to nothing.
- **The callers step stores, per record, the names that point at a caller, a symbol or a class that holds one** (`callers_names`).
- **Rule 2a rewrites each reference through those names**, longest prefix first: `urllib3.PoolManager.urlopen` becomes `urllib3.poolmanager.PoolManager.urlopen`. It then matches the result against the callers and the record's symbols by the same name, a member, or a name inside one.
  - The re-export rule is no longer used for callers, so two names that merely end alike no longer match.
  - Symbols keep their own rule (rule 2).

**Evidence.** The same shadow and the same panel, measured against the re-export rule:

| | Re-export rule | The package's own names |
|---|---:|---:|
| Records with callers | 2,280 | 2,293 |
| Callers stored | 85,105 | 87,627 |
| Names stored | none | 15,073 |
| Gzip asset (db-2026.11.27 alone: 4.3 MB) | 8.2 MB | 9.0 MB |
| Fixtures given the expected verdict, of 58 | 31 | 34 |
| Panel: CALLED, of 3,545 (db-2026.11.27 alone: 163) | 428 | 474 |

- **Fixtures:** still 0 false suppressions. Three programs that call the vulnerable code become CALLED:
  - `requests-session`;
  - `urllib3-poolmanager`, the re-exported class gap;
  - `langgraph-store-search`.
- **Panel: 10 alerts lost.**
  - 8 are collisions: Django's `default_storage.save` against `LayerMapping.save` and `PasswordResetForm.save`, GeoDjango's `DatabaseWrapper` and `Length`, and strawberry's two `GraphQLView`s.
  - 2 are uses through dispatch that only a collision had caught: authlib's `JsonWebKey.import_key` and dnspython's `resolver.query`.
- **Panel: 56 alerts gained.** Most are a re-exported class whose method is a caller, such as `aiohttp.ClientSession` reaching `ClientSession._request` (22 aiohttp alerts). Others are functions reached under their package names, such as `cryptography.hazmat.primitives.serialization.load_ssh_private_key`.
- **PyJWT's 27 alerts stay, now with real paths:** `jwt.decode -> PyJWT.decode -> PyJWT.decode_complete -> PyJWS.decode_complete -> PyJWS._load`. Under the re-export rule they had matched `PyJWS.decode` by name.
- **A sample of 40 of the 311 new alerts** (seed 20261128), each path read against the package's code: 33 genuine (Wilson 68–91%), 7 doubtful, 0 false.
  - 5 doubtful alerts match only a class named in the code, such as `QuerySet` or `PIL.Image.Image` in a type hint, to one of its methods.
  - 1 rests on a guessed receiver.
  - 1 reaches an exception class that is the record's symbol.
- **Scan time** for the 200+-dependency repositories: p50 1.95 s, p95 5.50 s.
- **Keeping a plain module's own imports too** stored 67,470 names (10.9 MB gzip). Restricting to the names users write kept every fixture change and cost 2 panel alerts. Both are Django's `AbstractBaseUser`, which Django re-exports through the plain module `django.contrib.auth.models`.

**Consequences.**
- **A collision of names no longer raises an alert through callers.** A wrong CALLED can still come from two sources:
  - the call graph's over-approximation: a guessed receiver, or a class body that only names a function;
  - a class named only in a type hint, matched to its methods by membership (no longer: see the [amendment of 2026-11-29](#amendment-2026-11-29-a-reference-that-only-names-a-type)).
- **Re-exports the source does not show are missed:** a package `__getattr__` that loads names lazily, names added through `globals()`, and a plain module's re-exports. Missing one leaves the alert as it would be without callers.
- **Symbols still match by the re-export rule** (rule 2), because most records have no stored names. Rule 2a does reach a symbol under a name the package binds to it.

## Amendment, 2026-11-29: a reference that only names a type

**Context.** The amendment above left one known source of wrong CALLED alerts: a class named only in a type hint, matched to one of its methods. On the panel, the doubtful alerts of that kind also named the class in `isinstance` tests, such as `isinstance(obj, Image.Image)` matched to `Image.Image._reload_exif`. A hint and a type test name a class, but they run none of its code, so no call path starts there.

**Decision.**
- **The scanner marks a reference that only names a type** (`Reference.type_only`). That covers a reference inside a type hint (a parameter's, a return's, an annotated assignment's, a `type` alias's or a type parameter's bound), and the class an `isinstance` or `issubclass` call tests against. A string hint is not a reference at all, as before.
- **Rule 2a does not count such a reference.** Any other reference to the same class, such as `Image.Image(...)` or `Image.open(...)`, counts as before.
- **Rule 2 is unchanged.** A type hint naming a vulnerable symbol, its class or an entry point is still a reference. The objects it describes may have the symbol called on them through names the scanner cannot type.

**Evidence.** The same shadow and the same panel as [ADR 0018](0018-a-name-the-package-defines-is-not-a-re-export.md) (callers on db-2026.11.27, graph revision 5).

| Variant: what rule 2a does with a reference that only names a type | Panel alerts CALLED through callers, of 251 |
|---|---:|
| Counts it (as before) | 251 |
| Ignores a type hint only | 249 |
| Ignores a hint or a type test when it matches a method of the class | 244 |
| The same, unless the code uses that method's name somewhere | 245 |
| **Ignores a hint or a type test** | **243** |

- **The 8 alerts that leave CALLED** become UNKNOWN, as they were without callers. 7 were CALLED on the name of a type alone:
  - Pillow, 3: `Image.Image` in a hint and an `isinstance` test, matched to `_reload_exif` and `__array_interface__` (langflow);
  - Werkzeug, 2: `isinstance(data, Response)` matched to `Response.__call__`, which Flask runs for every response whatever the project does (redash), and a `request: Request` hint matched to `Request.from_values`, a test helper (superset);
  - Django, 1: an `Optional[UploadedFile]` hint matched to `UploadedFile._set_name` (posthog);
  - urllib3, 1: an `isinstance` test on `ConnectTimeoutError`, whose path reaches only the exception class that is the record's symbol (awx).

  The eighth may be a real use. Zulip hints `im: Image.Image`, tests it against `GifImagePlugin.GifImageFile` and calls `im.seek(...)`, and `GifImageFile.seek` is a caller. The scanner cannot type `im`, so it cannot tell that `seek` from any other.
- **The variants that keep more** keep the urllib3 exception (a method match only), and the zulip alert too (a method name used anywhere in the project, which any `.seek` satisfies). Neither test is evidence that a path starts in the project's code, so the simplest rule is taken.
- **Fixtures** ([report](../reports/reachability-fixtures-db-2026.11.27-shadow-callers.md)): still 0 false suppressions. `pyyaml-annotation-only`, which names `yaml.FullLoader` only in a hint and does not call the vulnerable code, goes from CALLED (noise) to UNKNOWN. Programs given the verdict correct data would give fall from 34 to 33, because correct high-confidence data gives CALLED there through rule 2.
- **Panel** ([report](../reports/panel-db-2026.11.27-shadow-callers.md)): CALLED falls from 468 to 460 of 3,545, the 8 above; they become UNKNOWN for dynamic use of the package (7) or because the project runs it as a command (1), and no other verdict moves. Scan time for the 5 repositories with 200 or more dependencies: p50 2.20 s, p95 6.34 s, on a machine busy with other work. Measured as CPU time, the minimum of 15 code scans moves from 2.11 to 2.16 s for netbox, 4.26 to 4.46 s for saleor and 3.01 to 3.02 s for zulip.

**Consequences.**
- **A project that uses a class only through hinted parameters,** such as `def handle(session: requests.Session): session.get(url)`, gets no CALLED from callers. The alert is UNKNOWN, as without callers, never "not called".
- **Other references to a class still match its methods:** a call, a base class or an argument. That is how most re-exported classes reach their callers, such as `aiohttp.ClientSession` reaching `ClientSession._request`. Whether the project calls that method is not checked.

## Amendment, 2026-11-29: in the nightly

**Decision.**
- **Every database rewrite keeps the callers that still describe their record.** `update-db`, `merge-llm` and `import-names` keep a record's stored callers while its symbols and entry points are the ones they were computed for (`callers.carried`, checked by the stored digest).
  - A record that is rebuilt, re-extracted with other entry points, or relabelled with other import names loses them.
  - The `callers` step then computes them again.
- **The nightly runs the `callers` step after import names and before the gate,** on the nights it publishes.
  - It reads only the release files of records without a valid entry, at most two at a time.
  - It gets a 45-minute budget. Past it, no further file is started (`--max-minutes`), and the records left wait for the next night.
- **A new gate check, `callers_kept`:** a record that had callers in the previous release, and still has the symbols and entry points they were computed for, must have them still. A rewrite that dropped the tables would otherwise ship without anyone noticing.
- **The release notes say how many records carry callers.**
- **The first release with callers is built by hand.** The `callers` step runs over the current release from the local cache of release files (about 20 minutes), and the result is gated and published like a merge release. From then on, the nightly reads only each night's changes.

**Evidence.** A night simulated on the change from db-2026.11.26 to db-2026.11.27:
- The rewrite carried 3,805 of 3,814 records' callers.
- The step computed the other 9 online, from an empty cache, in 11 seconds. It read 5 release files and downloaded 44.6 MB, with a peak of 462 MB of memory.
- The gate passed, including `callers_kept`.
