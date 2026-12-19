from pathlib import Path

import pytest

from app.checks.cli import main


def test_import_of_an_invalid_file_fails_and_prints_the_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    file = tmp_path / "bad.yaml"
    file.write_text("- key: Not A Key\n")

    exit_code = main(["import", str(file)])

    assert exit_code == 1
    assert "Not A Key.key" in capsys.readouterr().err
