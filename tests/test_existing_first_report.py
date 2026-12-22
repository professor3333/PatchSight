"""E20's committed report regenerates exactly from the committed bundles, offline."""

from pathlib import Path

from typer.testing import CliRunner

from patchsight.pipeline.__main__ import app

REPO = Path(__file__).resolve().parents[1]
NAME = "existing-first-dunlap-v1"


def test_the_committed_report_regenerates_exactly(tmp_path: Path) -> None:
    for linked in ("benchmarks", "splits", "configs"):
        (tmp_path / linked).symlink_to(REPO / linked)
    (tmp_path / "docs" / "reports").mkdir(parents=True)
    result = CliRunner().invoke(app, ["existing-first-report", "--root", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert "verdict: pass (F1 0.674 to 0.689" in result.output  # declared, run once
    for suffix in (".md", ".json"):
        produced = (tmp_path / "docs" / "reports" / f"{NAME}{suffix}").read_text()
        assert produced == (REPO / "docs" / "reports" / f"{NAME}{suffix}").read_text()
