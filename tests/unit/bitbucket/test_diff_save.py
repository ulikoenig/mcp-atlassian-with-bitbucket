"""The diff ``save_to_file`` artifact: confined, unpredictable, owner-only."""

import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from mcp_atlassian_with_bitbucket_and_privacy.bitbucket import client as client_mod
from mcp_atlassian_with_bitbucket_and_privacy.bitbucket.client import BitbucketClient
from mcp_atlassian_with_bitbucket_and_privacy.bitbucket.config import BitbucketConfig
from mcp_atlassian_with_bitbucket_and_privacy.utils import io as io_mod

DIFF = "diff --git a/f b/f\n+secret line\n"

posix_only = pytest.mark.skipif(
    sys.platform == "win32", reason="POSIX permission bits and ownership"
)


@pytest.fixture
def files_root(tmp_path, monkeypatch):
    """A file root plus a separate, empty system temp directory."""
    root = tmp_path / "root"
    root.mkdir()
    sys_tmp = tmp_path / "systmp"
    sys_tmp.mkdir()
    monkeypatch.setenv(io_mod.FILES_DIR_ENV, str(root))
    monkeypatch.setattr(io_mod, "_remote_transport_active", False)
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(sys_tmp))
    return root


@pytest.fixture
def client():
    config = BitbucketConfig(
        url="https://bitbucket.company.com",
        auth_type="pat",
        personal_token="test-pat",
        project_key="PROJ",
    )
    with patch.object(BitbucketClient, "_validate_connection"):
        return BitbucketClient(config=config)


def _save(client, pr_id=7, content=DIFF):
    with patch.object(BitbucketClient, "_request", return_value=content):
        return client.get_pull_request_diff(
            repo_slug="repo", pr_id=pr_id, save_to_file=True
        )


def test_artifact_lands_under_file_root_not_system_temp(client, files_root, tmp_path):
    result = _save(client)

    path = Path(result["file_path"]).resolve()
    assert path.is_relative_to(files_root.resolve())
    assert path.read_text(encoding="utf-8") == DIFF
    assert list((tmp_path / "systmp").iterdir()) == []


def test_name_is_not_derived_from_pr_id_alone(client, files_root):
    path = Path(_save(client, pr_id=7)["file_path"])

    assert path.name != "bitbucket-pr-7-diff.txt"
    assert re.fullmatch(r"bitbucket-pr-7-diff-[A-Za-z0-9_-]{16,}\.txt", path.name)


def test_two_callers_with_same_pr_id_get_distinct_files(client, files_root):
    first = _save(client, content="first diff\n")
    second = _save(client, content="second diff\n")

    assert first["file_path"] != second["file_path"]
    assert Path(first["file_path"]).read_text(encoding="utf-8") == "first diff\n"
    assert Path(second["file_path"]).read_text(encoding="utf-8") == "second diff\n"


def test_old_predictable_temp_name_is_never_written(client, files_root, tmp_path):
    planted = tmp_path / "systmp" / "bitbucket-pr-7-diff.txt"
    planted.write_text("attacker owned", encoding="utf-8")

    _save(client, pr_id=7)

    assert planted.read_text(encoding="utf-8") == "attacker owned"


def test_existing_file_at_chosen_name_is_not_reused(client, files_root, monkeypatch):
    out = files_root / client_mod._DIFF_DIR_NAME
    out.mkdir()
    planted = out / "bitbucket-pr-7-diff-fixedtoken.txt"
    planted.write_text("attacker owned", encoding="utf-8")
    tokens = iter(["fixedtoken", "freshtoken"])
    monkeypatch.setattr(client_mod.secrets, "token_urlsafe", lambda n: next(tokens))

    result = _save(client, pr_id=7)

    assert planted.read_text(encoding="utf-8") == "attacker owned"
    assert result["file_path"].endswith("bitbucket-pr-7-diff-freshtoken.txt")


def test_planted_symlink_at_chosen_name_is_not_followed(
    client, files_root, tmp_path, monkeypatch
):
    out = files_root / client_mod._DIFF_DIR_NAME
    out.mkdir()
    victim = tmp_path / "victim.txt"
    link = out / "bitbucket-pr-7-diff-fixedtoken.txt"
    try:
        link.symlink_to(victim)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available")
    tokens = iter(["fixedtoken", "freshtoken"])
    monkeypatch.setattr(client_mod.secrets, "token_urlsafe", lambda n: next(tokens))

    result = _save(client, pr_id=7)

    assert not victim.exists()
    assert result["file_path"].endswith("freshtoken.txt")


def test_symlinked_artifact_directory_is_refused(client, files_root, tmp_path):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    try:
        (files_root / client_mod._DIFF_DIR_NAME).symlink_to(
            elsewhere, target_is_directory=True
        )
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available")

    with pytest.raises(ValueError):
        _save(client)

    assert list(elsewhere.iterdir()) == []


@pytest.mark.skipif(sys.platform != "win32", reason="NTFS junctions")
def test_junctioned_artifact_directory_is_refused(client, files_root, tmp_path):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    made = subprocess.run(  # noqa: S603
        [
            "cmd",
            "/c",
            "mklink",
            "/J",
            str(files_root / client_mod._DIFF_DIR_NAME),
            str(elsewhere),
        ],
        capture_output=True,
        check=False,
    )
    if made.returncode != 0:
        pytest.skip("cannot create a junction")

    with pytest.raises(ValueError):
        _save(client)

    assert list(elsewhere.iterdir()) == []


def test_file_root_confinement_applies_on_remote_transport(
    client, tmp_path, monkeypatch
):
    root = tmp_path / "remote-root"
    sys_tmp = tmp_path / "systmp"
    sys_tmp.mkdir()
    monkeypatch.delenv(io_mod.FILES_DIR_ENV, raising=False)
    monkeypatch.setattr(io_mod, "default_files_dir", lambda: root)
    monkeypatch.setattr(io_mod, "_remote_transport_active", True)
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(sys_tmp))

    result = _save(client)

    assert Path(result["file_path"]).resolve().is_relative_to(root.resolve())
    assert list(sys_tmp.iterdir()) == []


@posix_only
def test_artifact_and_directory_are_owner_only(client, files_root):
    old_umask = os.umask(0)
    try:
        path = Path(_save(client)["file_path"])
    finally:
        os.umask(old_umask)

    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700


@posix_only
def test_wide_open_existing_directory_is_tightened(client, files_root):
    out = files_root / client_mod._DIFF_DIR_NAME
    out.mkdir()
    out.chmod(0o777)

    _save(client)

    assert stat.S_IMODE(out.stat().st_mode) == 0o700


def test_stale_artifacts_are_pruned_and_others_kept(client, files_root):
    out = files_root / client_mod._DIFF_DIR_NAME
    out.mkdir()
    old = time.time() - client_mod._DIFF_MAX_AGE_SECONDS - 60
    stale = out / "bitbucket-pr-1-diff-stale.txt"
    stale.write_text("old", encoding="utf-8")
    os.utime(stale, (old, old))
    foreign = out / "notes.txt"
    foreign.write_text("keep", encoding="utf-8")
    os.utime(foreign, (old, old))
    recent = out / "bitbucket-pr-2-diff-recent.txt"
    recent.write_text("new", encoding="utf-8")

    _save(client)

    assert not stale.exists()
    assert foreign.exists()
    assert recent.exists()


def _saved_files(root):
    return sorted((root / "bitbucket-diffs").iterdir())


@pytest.mark.security_regression
def test_file_count_never_passes_the_ceiling(client, files_root, monkeypatch):
    monkeypatch.setenv("BITBUCKET_DIFF_MAX_FILES", "3")
    for n in range(10):
        _save(client, pr_id=n, content=f"diff {n}\n")
        assert len(_saved_files(files_root)) <= 3
    assert len(_saved_files(files_root)) == 3


@pytest.mark.security_regression
def test_total_bytes_never_pass_the_ceiling(client, files_root, monkeypatch):
    monkeypatch.setenv("BITBUCKET_DIFF_MAX_BYTES", "100")
    for n in range(10):
        _save(client, pr_id=n, content="x" * 40)
        used = sum(f.stat().st_size for f in _saved_files(files_root))
        assert used <= 100


def test_oldest_file_is_removed_first(client, files_root, monkeypatch):
    monkeypatch.setenv("BITBUCKET_DIFF_MAX_FILES", "2")
    first = Path(_save(client, content="one\n")["file_path"])
    os.utime(first, (time.time() - 100, time.time() - 100))
    second = Path(_save(client, content="two\n")["file_path"])
    third = Path(_save(client, content="three\n")["file_path"])

    assert not first.exists()
    assert second.exists()
    assert third.exists()


@pytest.mark.security_regression
def test_single_diff_over_the_byte_ceiling_is_refused(
    client, files_root, monkeypatch
):
    monkeypatch.setenv("BITBUCKET_DIFF_MAX_BYTES", "10")
    with pytest.raises(ValueError, match="byte limit"):
        _save(client, content="x" * 11)
    assert _saved_files(files_root) == []


def test_ceiling_zero_turns_the_cap_off(client, files_root, monkeypatch):
    monkeypatch.setenv("BITBUCKET_DIFF_MAX_FILES", "0")
    monkeypatch.setenv("BITBUCKET_DIFF_MAX_BYTES", "0")
    for n in range(5):
        _save(client, pr_id=n)
    assert len(_saved_files(files_root)) == 5
