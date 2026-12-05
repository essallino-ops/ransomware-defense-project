"""The agent must never block the user's programs: a file it is reading/hashing
must stay renamable and deletable (Windows sharing violation, WinError 32)."""
import hashlib
import os

from agent.fim import file_digest, open_shared


def test_open_shared_reads_content(tmp_path):
    p = tmp_path / "doc.txt"
    p.write_bytes(b"hello world" * 100)
    with open_shared(str(p)) as f:
        assert f.read() == b"hello world" * 100
    sha, size, _ = file_digest(str(p), 10_000_000)
    assert sha == hashlib.sha256(b"hello world" * 100).hexdigest() and size == 1100


def test_file_open_by_agent_can_be_renamed_and_deleted(tmp_path):
    a, b = tmp_path / "a.txt", tmp_path / "b.txt"
    a.write_text("data")
    b.write_text("data")
    with open_shared(str(a)) as fa, open_shared(str(b)) as fb:
        os.replace(str(a), str(tmp_path / "a.locked"))   # what an app (or ransomware) does
        os.remove(str(b))
        assert fa.read() == b"data" and fb.read() == b"data"
    assert not a.exists() and (tmp_path / "a.locked").exists() and not b.exists()


def test_missing_file_raises_oserror(tmp_path):
    try:
        open_shared(str(tmp_path / "missing.txt"))
    except OSError:
        pass
    else:
        raise AssertionError("expected OSError")
    assert file_digest(str(tmp_path / "missing.txt"), 100) is None
