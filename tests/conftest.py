from pathlib import Path
import pytest
from nvforensics.rm import tables
from nvforensics.gmmu import fmt

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def test_tables(monkeypatch):
    # Test-only data stays outside the installed framework and runtime package.
    tables._load_package.cache_clear()
    fmt._load_package.cache_clear()
    monkeypatch.setattr(tables, "TABLES_DIR", ROOT / "tests" / "fixtures" / "rm_tables")
    monkeypatch.setattr(fmt, "FORMATS_DIR", ROOT / "tests" / "fixtures" / "gmmu_formats")
    yield
    tables._load_package.cache_clear()
    fmt._load_package.cache_clear()
