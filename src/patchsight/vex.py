"""OpenVEX for statements a person approved (ADR 0019, design rule 9). No LLM.

A VEX statement tells others whether a product is affected by a vulnerability in one of its
components, and a ``not_affected`` one makes their scanners stop reporting it. PatchSight never
makes that claim itself: a person writes each statement in an approvals file, and ``vex``
checks it against a fresh scan and writes it in OpenVEX 0.2.0 form.

* Every statement must match an alert of the scan: the same vulnerability, by any ID the scan
  or the database knows for it (a CVE, too), and the same package and version.
* ``not_affected`` needs a justification from OpenVEX's list and an impact statement, and is
  refused for an alert the scan marks CALLED: the scan sees a reference into the vulnerable
  code, so the statement contradicts the evidence.
* One statement per alert: a second one about the same vulnerability and package version,
  by whichever ID, is refused. OpenVEX gives one status per vulnerability and product, and its
  schema accepts no repeated statement.
* All or nothing: any problem, and no document is written.
"""

import hashlib
import json
import tomllib
import uuid
from collections.abc import Callable, Sequence
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from patchsight.names import canonical_package_name
from patchsight.scan.verdicts import Alert

CONTEXT = "https://openvex.dev/ns/v0.2.0"
Status = Literal["not_affected", "affected", "under_investigation"]
# OpenVEX 0.2.0's justifications for not_affected.
Justification = Literal[
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
]


class Approval(BaseModel):
    """One statement, as a person wrote and approved it."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    vulnerability: str = Field(min_length=1)
    package: str = Field(min_length=1)
    version: str = Field(min_length=1)
    status: Status
    justification: Justification | None = None
    impact: str | None = None  # not_affected: why, in the person's words
    action: str | None = None  # affected: what users should do
    approved_by: str = Field(min_length=1)
    approved_on: date

    @model_validator(mode="after")
    def _fields_for_status(self) -> "Approval":
        if self.status == "not_affected" and not (self.justification and self.impact):
            raise ValueError("not_affected needs a justification and an impact statement")
        if self.status != "not_affected" and (self.justification or self.impact):
            raise ValueError("only not_affected takes a justification and an impact statement")
        if self.status == "affected" and not self.action:
            raise ValueError("affected needs an action statement")
        if self.status != "affected" and self.action:
            raise ValueError("only affected takes an action statement")
        return self


class Approvals(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    product: str = Field(min_length=1)  # what the statements are about: the user's project
    author: str = Field(min_length=1)  # who issues the document
    statement: tuple[Approval, ...] = ()


class ApprovalsError(ValueError):
    """The approvals file cannot be used: every problem, one per line."""


def load_approvals(path: Path) -> Approvals:
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ApprovalsError(f"no approvals file at {path}") from None
    except tomllib.TOMLDecodeError as error:
        raise ApprovalsError(f"{path}: not valid TOML: {error}") from None
    try:
        approvals = Approvals.model_validate(raw)
    except ValidationError as error:
        problems = [
            f"{path}: {'.'.join(str(p) for p in e['loc']) or 'file'}: {e['msg']}"
            for e in error.errors()
        ]
        raise ApprovalsError("\n".join(problems)) from None
    if not approvals.statement:
        raise ApprovalsError(f"{path}: no statements; vex writes only approved statements")
    return approvals


def _ids(alert: Alert, aliases_of: Callable[[str], Sequence[str]]) -> list[str]:
    """Every ID of the alert's vulnerability: the scan's, then the database's aliases."""
    known = [alert.advisory, *alert.aliases, *aliases_of(alert.advisory)]
    return list(dict.fromkeys(i.upper() for i in known))


def _matches(approval: Approval, alert: Alert, ids: Sequence[str]) -> bool:
    return (
        approval.vulnerability.upper() in ids
        and canonical_package_name(approval.package) == canonical_package_name(alert.package)
        and approval.version == alert.version
    )


def purl(package: str, version: str) -> str:
    return f"pkg:pypi/{canonical_package_name(package)}@{version}"


def _rfc3339(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def build(
    approvals: Approvals,
    alerts: Sequence[Alert],
    db_version: str,
    tool_version: str,
    timestamp: datetime,
    aliases_of: Callable[[str], Sequence[str]] = lambda advisory: (),
) -> dict[str, object]:
    """The OpenVEX document, or ``ApprovalsError`` listing every statement that cannot stand.
    ``aliases_of`` gives every ID the database knows for an advisory, such as its CVE."""
    ids = {id(alert): _ids(alert, aliases_of) for alert in alerts}
    problems = []
    statements = []
    first: dict[tuple[str, str, str], int] = {}  # alert -> the statement that covers it
    for n, approval in enumerate(approvals.statement, 1):
        label = f"statement {n} ({approval.vulnerability}, {approval.package} {approval.version})"
        found = [a for a in alerts if _matches(approval, a, ids[id(a)])]
        if not found:
            problems.append(f"{label}: the scan has no such alert; the version may no longer be "
                            "pinned, or the ID belongs to another package")  # fmt: skip
            continue
        alert = found[0]
        key = (alert.advisory, canonical_package_name(alert.package), alert.version)
        if key in first:
            problems.append(f"{label}: repeats statement {first[key]}, which is about the same "
                            f"alert ({alert.advisory}); keep one statement per alert")  # fmt: skip
            continue
        first[key] = n
        if approval.status == "not_affected" and alert.verdict == "CALLED":
            problems.append(f"{label}: the scan marks it CALLED ({alert.reason}), so it cannot "
                            "be declared not affected; if the data is wrong, use "
                            "'patchsight report'")  # fmt: skip
            continue
        statement: dict[str, object] = {
            "vulnerability": {"name": alert.advisory, "aliases": ids[id(alert)][1:]},
            "timestamp": _rfc3339(
                datetime.combine(approval.approved_on, datetime.min.time(), tzinfo=UTC)
            ),
            "products": [
                {
                    "@id": approvals.product,
                    "subcomponents": [{"@id": purl(alert.package, alert.version)}],
                }
            ],
            "status": approval.status,
        }
        if approval.status == "not_affected":
            statement["justification"] = approval.justification
            statement["impact_statement"] = approval.impact
        if approval.status == "affected":
            statement["action_statement"] = approval.action
        statement["status_notes"] = (
            f"Approved by {approval.approved_by} on {approval.approved_on.isoformat()}. "
            f"PatchSight scan, database {db_version}: {alert.verdict} ({alert.reason})."
        )
        statements.append(statement)
    if problems:
        raise ApprovalsError("\n".join(problems))
    # The same statements give the same document ID; only the issue time differs.
    digest = hashlib.sha256(
        json.dumps([approvals.product, approvals.author, statements], sort_keys=True).encode()
    ).hexdigest()
    return {
        "@context": CONTEXT,
        "@id": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'patchsight-vex:{digest}')}",
        "author": approvals.author,
        "timestamp": _rfc3339(timestamp),
        "version": 1,
        "tooling": f"patchsight {tool_version}",
        "statements": statements,
    }


def render(document: dict[str, object]) -> str:
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"
