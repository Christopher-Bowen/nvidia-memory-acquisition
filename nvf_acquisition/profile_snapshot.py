"""Private, verified copies of profile inputs for one generation operation."""
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from nvforensics.profile import FILES


@contextmanager
def snapshot(profile):
    """Use the bytes whose hashes the loaded manifest names, even during a rebuild."""
    with TemporaryDirectory(prefix="nvf-profile-") as tmp:
        paths = {}
        for kind, name in FILES.items():
            path = Path(tmp) / name
            path.write_bytes(profile.verified_bytes(kind))
            paths[kind] = path
        yield paths
