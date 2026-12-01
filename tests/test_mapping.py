from hypothesis import given
from hypothesis import strategies as st

from patchsight.pipeline.diffs.hunks import Hunk, diff_hunks
from patchsight.pipeline.diffs.mapping import definitions, language_for, map_hunks

PYTHON = b"""import os

LIMIT = 10


@cache
def load(path):
    def helper():
        return 1
    return helper()


class Loader:
    mode = "safe"

    def read(self):
        return 1

    async def aread(self):
        return 2

    class Inner:
        def deep(self):
            return 3
"""

GO = b"""package p

import "io"

type Reader struct{ r io.Reader }

func Parse(b []byte) error {
	f := func() int { return 1 }
	_ = f
	return nil
}

func (r *Reader) Read(b []byte) (int, error) {
	return 0, nil
}

func (s Set[K]) Add(k K) {}

func (t T) Value() int { return 1 }
"""


def _hunk(index: int, removed: tuple[int, ...] = (), added: tuple[int, ...] = ()) -> Hunk:
    return Hunk(index=index, old_start=1, old_count=0, new_start=1, new_count=0,
                removed=removed, added=added)  # fmt: skip


def test_language_by_suffix() -> None:
    assert language_for("a/b.py") == "python"
    assert language_for("a/b.go") == "go"
    assert language_for("a/b.c") is None


def test_python_definitions() -> None:
    found, errors = definitions(PYTHON, "python")
    assert not errors
    assert [(d.name, d.kind) for d in found] == [
        ("load", "function"),
        ("Loader", "class"),
        ("Loader.read", "method"),
        ("Loader.aread", "method"),
        ("Loader.Inner", "class"),
        ("Loader.Inner.deep", "method"),
    ]
    load = found[0]
    assert (load.start_line, load.end_line) == (6, 10)  # includes the decorator


def test_go_definitions_use_vulndb_names() -> None:
    found, errors = definitions(GO, "go")
    assert not errors
    assert [(d.name, d.kind) for d in found] == [
        ("Parse", "function"),
        ("Reader.Read", "method"),
        ("Set.Add", "method"),
        ("T.Value", "method"),
    ]


def test_python_changes_go_to_the_innermost_addressable_definition() -> None:
    hunks = [
        _hunk(0, removed=(1,), added=(1,)),  # import: module level
        _hunk(1, added=(9,)),  # inside nested helper: belongs to load
        _hunk(2, removed=(14,)),  # class attribute: belongs to the class
        _hunk(3, added=(17, 24)),  # a method, and a method of a nested class
    ]
    mapping = map_hunks("pkg/loader.py", "python", PYTHON, PYTHON, hunks)
    assert {(c.name, c.sides, c.hunks) for c in mapping.changed} == {
        ("load", ("post",), (1,)),
        ("Loader", ("pre",), (2,)),
        ("Loader.read", ("post",), (3,)),
        ("Loader.Inner.deep", ("post",), (3,)),
    }
    assert mapping.module_level_hunks == (0,)


def test_go_closure_and_type_changes() -> None:
    hunks = [_hunk(0, added=(8,)), _hunk(1, removed=(5,)), _hunk(2, added=(14,))]
    mapping = map_hunks("p/reader.go", "go", GO, GO, hunks)
    assert {c.name for c in mapping.changed} == {"Parse", "Reader.Read"}
    assert mapping.module_level_hunks == (1,)


def test_added_and_deleted_definitions() -> None:
    old = b"def keep():\n    return 1\n\ndef gone():\n    return 2\n"
    new = b"def keep():\n    return 10\n\ndef fresh():\n    return 3\n"
    hunks = diff_hunks(old.decode(), new.decode())
    mapping = map_hunks("m.py", "python", old, new, hunks)
    assert {(c.name, c.sides) for c in mapping.changed} == {
        ("keep", ("pre", "post")),
        ("gone", ("pre",)),
        ("fresh", ("post",)),
    }


def test_new_file_maps_only_the_post_side() -> None:
    new = b"def created():\n    return 1\n"
    mapping = map_hunks("m.py", "python", None, new, diff_hunks(None, new.decode()))
    assert [(c.name, c.sides) for c in mapping.changed] == [("created", ("post",))]
    assert (mapping.known_names, mapping.vulnerable_names) == (("created",), ())


def test_vulnerable_names_are_the_definitions_before_the_fix() -> None:
    # "touched" gains a line only (post side alone) but exists before the fix; "Handler" and
    # its method are new; "View.dispatch" is a method the fix adds to an existing class.
    old = b"def touched():\n    return 1\n\nclass View(Base):\n    x = 1\n"
    new = (
        b"def touched():\n    check()\n    return 1\n\nclass View(Base):\n    x = 1\n\n"
        b"    def dispatch(self):\n        check()\n\n"
        b"class Handler:\n    def get(self):\n        return touched()\n\n"
        b"def fresh():\n    return 2\n"
    )
    mapping = map_hunks("m.py", "python", old, new, diff_hunks(old.decode(), new.decode()))
    assert ("touched", ("post",)) in {(c.name, c.sides) for c in mapping.changed}
    every = ("Handler", "Handler.get", "View", "View.dispatch", "fresh", "touched")
    assert mapping.known_names == every
    assert mapping.vulnerable_names == ("View", "touched")
    # Rule 5 (#193): new functions and classes are not entry points at the vulnerable
    # version; a method added to an existing class may override an inherited name (rule 3).
    assert mapping.entry_point_names(vulnerable_side=False) == every
    assert mapping.entry_point_names(vulnerable_side=True) == ("View", "View.dispatch", "touched")


def test_a_method_added_to_an_existing_go_type_may_be_an_entry_point() -> None:
    # Go has no definition for the type itself; its other methods show it existed.
    old = b"package p\n\nfunc (p *Pool) Add() {}\n"
    new = (
        b"package p\n\nfunc (p *Pool) Add() { check() }\n\nfunc (p *Pool) Report() {}\n\n"
        b"func (c *Cache) Get() {}\n\nfunc Validate() {}\n"
    )
    mapping = map_hunks("p.go", "go", old, new, diff_hunks(old.decode(), new.decode()))
    assert mapping.vulnerable_names == ("Pool.Add",)
    assert mapping.entry_point_names(vulnerable_side=True) == ("Pool.Add", "Pool.Report")


def test_syntax_errors_are_flagged_not_fatal() -> None:
    broken = b"def ok():\n    return 1\n\ndef bad(:\n"
    found, errors = definitions(broken, "python")
    assert errors
    assert "ok" in {d.name for d in found}


@given(st.sets(st.integers(1, PYTHON.count(b"\n")), max_size=10))
def test_every_changed_line_is_accounted_for(lines: set[int]) -> None:
    found, _ = definitions(PYTHON, "python")
    hunks = [_hunk(i, added=(line,)) for i, line in enumerate(sorted(lines))]
    mapping = map_hunks("m.py", "python", PYTHON, PYTHON, hunks)
    names = {c.name for c in mapping.changed}
    for hunk in hunks:
        (line,) = hunk.added
        inside = [d for d in found if d.start_line <= line <= d.end_line]
        if inside:
            assert min(inside, key=lambda d: d.end_line - d.start_line).name in names
        else:
            assert hunk.index in mapping.module_level_hunks


REGISTRATION = b"""class Constructor:
    def construct_object(self, node):
        return node

    def construct_safe(self, node):
        return node


Constructor.add("tag:object", Constructor.construct_safe)
"""

PATTERNS = b"""import re

PATTERNS = [
    re.compile(r"a+"),
]
__version__ = "1.0"


def check(text):
    return any(p.match(text) for p in PATTERNS)


def unrelated(text):
    return text.upper()


class Guard:
    def scan(self, text):
        if check(text):
            return [p for p in PATTERNS if p.search(text)]
        return []
"""


def test_module_level_changes_reference_the_definitions_they_name() -> None:
    fixed = REGISTRATION.replace(b"construct_safe)", b"construct_object)  # 'Constructor.x'")
    hunks = diff_hunks(REGISTRATION.decode(), fixed.decode())
    mapping = map_hunks("lib/c.py", "python", REGISTRATION, fixed, hunks)
    assert mapping.changed == ()  # the paper's "vulnerable function unchanged" case
    assert mapping.module_level_hunks
    assert [d.name for d in mapping.referenced] == [
        "Constructor", "Constructor.construct_object", "Constructor.construct_safe",
    ]  # fmt: skip


def test_a_form_feed_does_not_move_the_lines_after_it() -> None:
    """str.splitlines() breaks at a form feed; a diff and tree-sitter do not. A page break at
    the top of a file once moved every computed change one line down, into the next method."""
    old = (b"\x0c\nclass A:\n    def f(self):\n        return 1\n"
           b"    def g(self):\n        return 2\n")  # fmt: skip
    new = old.replace(b"return 1", b"return 9")
    mapping = map_hunks("pkg/a.py", "python", old, new, diff_hunks(old.decode(), new.decode()))
    assert [c.name for c in mapping.changed] == ["A.f"]


def test_a_changed_constant_references_the_definitions_that_use_it() -> None:
    fixed = PATTERNS.replace(b'r"a+"', b'r"a{1,10}"').replace(b'"1.0"', b'"1.1"')
    hunks = diff_hunks(PATTERNS.decode(), fixed.decode())
    mapping = map_hunks("pkg/guard.py", "python", PATTERNS, fixed, hunks)
    assert mapping.changed == ()
    assert sorted(d.name for d in mapping.referenced) == ["Guard.scan", "check"]
    assert {d.kind for d in mapping.referenced} == {"function", "method"}
    bump = PATTERNS.replace(b'"1.0"', b'"1.1"')  # __version__ names nothing
    assert (
        map_hunks(
            "pkg/guard.py", "python", PATTERNS, bump, diff_hunks(PATTERNS.decode(), bump.decode())
        ).referenced
        == ()
    )


def test_go_module_level_changes_reference_nothing() -> None:
    fixed = GO.replace(b"r io.Reader", b"r io.ReadCloser")
    hunks = diff_hunks(GO.decode(), fixed.decode())
    assert map_hunks("p.go", "go", GO, fixed, hunks).referenced == ()
