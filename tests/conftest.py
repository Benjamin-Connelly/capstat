"""Test bootstrap: put the repo root on sys.path and provide a loader for the
hyphenated single-file CLIs (which aren't importable by normal `import`)."""
import importlib.util
import sys
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def load_cli(filename: str) -> ModuleType:
    """Load a `*-triage.py` CLI as a module by file path."""
    path = ROOT / filename
    mod_name = filename.replace("-", "_").removesuffix(".py")
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod
