import os
import tempfile

# Use a temp-file SQLite database for tests (in-memory DBs don't share across sessions)
_tmpdir = tempfile.mkdtemp(prefix="dnsguard-test-")
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{os.path.join(_tmpdir, 'test.db').replace(os.sep, '/')}"
