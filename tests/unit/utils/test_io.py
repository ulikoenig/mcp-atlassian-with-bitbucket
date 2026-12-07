"""Tests for the I/O utilities module."""

import os
from pathlib import Path
from unittest.mock import patch

import pytest

from mcp_atlassian_with_bitbucket_and_privacy.utils.io import (
    is_read_only_mode,
    validate_safe_path,
)


def test_is_read_only_mode_default():
    """Test that is_read_only_mode returns False by default."""
    # Arrange - Make sure READ_ONLY_MODE is not set
    with patch.dict(os.environ, clear=True):
        # Act
        result = is_read_only_mode()

        # Assert
        assert result is False


def test_is_read_only_mode_true():
    """Test that is_read_only_mode returns True when environment variable is set to true."""
    # Arrange - Set READ_ONLY_MODE to true
    with patch.dict(os.environ, {"READ_ONLY_MODE": "true"}):
        # Act
        result = is_read_only_mode()

        # Assert
        assert result is True


def test_is_read_only_mode_yes():
    """Test that is_read_only_mode returns True when environment variable is set to yes."""
    # Arrange - Set READ_ONLY_MODE to yes
    with patch.dict(os.environ, {"READ_ONLY_MODE": "yes"}):
        # Act
        result = is_read_only_mode()

        # Assert
        assert result is True


def test_is_read_only_mode_one():
    """Test that is_read_only_mode returns True when environment variable is set to 1."""
    # Arrange - Set READ_ONLY_MODE to 1
    with patch.dict(os.environ, {"READ_ONLY_MODE": "1"}):
        # Act
        result = is_read_only_mode()

        # Assert
        assert result is True


def test_is_read_only_mode_on():
    """Test that is_read_only_mode returns True when environment variable is set to on."""
    # Arrange - Set READ_ONLY_MODE to on
    with patch.dict(os.environ, {"READ_ONLY_MODE": "on"}):
        # Act
        result = is_read_only_mode()

        # Assert
        assert result is True


def test_is_read_only_mode_uppercase():
    """Test that is_read_only_mode is case-insensitive."""
    # Arrange - Set READ_ONLY_MODE to TRUE (uppercase)
    with patch.dict(os.environ, {"READ_ONLY_MODE": "TRUE"}):
        # Act
        result = is_read_only_mode()

        # Assert
        assert result is True


def test_is_read_only_mode_false():
    """Test that is_read_only_mode returns False when environment variable is set to false."""
    # Arrange - Set READ_ONLY_MODE to false
    with patch.dict(os.environ, {"READ_ONLY_MODE": "false"}):
        # Act
        result = is_read_only_mode()

        # Assert
        assert result is False


# --- validate_safe_path tests ---


class TestValidateSafePath:
    """Tests for validate_safe_path."""

    def test_safe_relative_path(self, tmp_path: Path) -> None:
        """Relative path within base_dir is accepted."""
        result = validate_safe_path("subdir/file.txt", base_dir=tmp_path)
        assert result == (tmp_path / "subdir" / "file.txt").resolve()

    def test_safe_absolute_path_within_base(self, tmp_path: Path) -> None:
        """Absolute path inside base_dir is accepted."""
        target = tmp_path / "sub" / "file.txt"
        result = validate_safe_path(str(target), base_dir=tmp_path)
        assert result == target.resolve()

    def test_traversal_dotdot(self, tmp_path: Path) -> None:
        """Relative path with ../ escaping base_dir raises ValueError."""
        with pytest.raises(ValueError, match="Path traversal detected"):
            validate_safe_path("../../etc/passwd", base_dir=tmp_path)

    def test_traversal_absolute_outside(self, tmp_path: Path) -> None:
        """Absolute path outside base_dir raises ValueError."""
        with pytest.raises(ValueError, match="Path traversal detected"):
            validate_safe_path("/etc/passwd", base_dir=tmp_path)

    def test_traversal_nested(self, tmp_path: Path) -> None:
        """Nested traversal normalised by resolve() raises ValueError."""
        with pytest.raises(ValueError, match="Path traversal detected"):
            validate_safe_path("ok/../../../etc/shadow", base_dir=tmp_path)

    def test_defaults_to_cwd(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """When base_dir is None, defaults to os.getcwd()."""
        monkeypatch.chdir(tmp_path)
        result = validate_safe_path("child.txt")
        assert result == (tmp_path / "child.txt").resolve()


# --- Network and device paths (forced authentication) --------------------------

_UNC_AND_DEVICE_PATHS = [
    r"\\attacker\share\x.txt",
    r"\\attacker\share",
    "//attacker/share/x.txt",
    r"/\attacker/share/x.txt",
    r"\/attacker\share\x.txt",
    r"\\attacker@8080\DavWWWRoot\x.txt",
    r"\\attacker@SSL@443\DavWWWRoot\x.txt",
    r"\\?\UNC\attacker\share\x.txt",
    r"\\?\C:\x.txt",
    r"\\.\C:\x.txt",
    r"\\.\pipe\name",
    r"\??\UNC\attacker\share\x.txt",
]

_WINDOWS_ONLY_FORMS = [
    "D:x.txt",
    "D:\\x.txt",
    "D:/x.txt",
    "C:x.txt",
    "x.txt:stream",
    "sub/x.txt:stream:$DATA",
    "x.txt::$DATA",
    "C:\\base\\x.txt:stream",
]


@pytest.fixture
def resolve_guard(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Fail the test when a path with a network or device form is resolved.

    Resolving such a path on Windows makes the OS open it, which connects to
    the named host. Returns the list of resolved paths for further checks.
    """
    original = Path.resolve
    seen: list[str] = []

    def guarded(self: Path, *, strict: bool = False) -> Path:
        text = str(self)
        seen.append(text)
        assert not text.startswith(("\\\\", "//")), f"resolved {text}"
        return original(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", guarded)
    return seen


class TestUnsafePathReason:
    """String-level checks that run on every platform."""

    @pytest.mark.parametrize("raw", _UNC_AND_DEVICE_PATHS)
    def test_network_and_device_forms_refused(self, raw: str) -> None:
        from mcp_atlassian_with_bitbucket_and_privacy.utils.io import (
            unsafe_path_reason,
        )

        assert unsafe_path_reason(raw, frozenset(), windows=True)

    @pytest.mark.parametrize(
        "raw", [r"\\attacker\share\x.txt", r"\\?\UNC\attacker\share"]
    )
    def test_backslash_prefix_refused_on_every_platform(self, raw: str) -> None:
        from mcp_atlassian_with_bitbucket_and_privacy.utils.io import (
            unsafe_path_reason,
        )

        assert unsafe_path_reason(raw, frozenset(), windows=False)

    @pytest.mark.parametrize("raw", _WINDOWS_ONLY_FORMS)
    def test_windows_drive_and_stream_forms_refused(self, raw: str) -> None:
        from mcp_atlassian_with_bitbucket_and_privacy.utils.io import (
            unsafe_path_reason,
        )

        assert unsafe_path_reason(raw, frozenset({"c:"}), windows=True)

    @pytest.mark.parametrize("raw", ["a:b", "sub/x.txt:stream", "D:x"])
    def test_posix_keeps_colons(self, raw: str) -> None:
        from mcp_atlassian_with_bitbucket_and_privacy.utils.io import (
            unsafe_path_reason,
        )

        assert unsafe_path_reason(raw, frozenset(), windows=False) is None

    @pytest.mark.parametrize(
        "raw",
        [
            "x.txt",
            "sub/x.txt",
            "sub\\x.txt",
            "../x.txt",
            "C:\\base\\x.txt",
            "c:/base/x.txt",
            "/abs/x.txt",
            "\\rooted\\x.txt",
            "a b.txt",
        ],
    )
    def test_ordinary_paths_pass(self, raw: str) -> None:
        from mcp_atlassian_with_bitbucket_and_privacy.utils.io import (
            unsafe_path_reason,
        )

        assert unsafe_path_reason(raw, frozenset({"c:"}), windows=True) is None

    @pytest.mark.parametrize(
        "raw",
        [
            "NUL",
            "nul.txt",
            "sub/CON",
            "sub\\aux.log",
            "COM1",
            "lpt9.x",
            "C:/base/PRN",
            "NUL .txt",
            "COM¹",
        ],
    )
    def test_reserved_device_names_refused_on_windows(self, raw: str) -> None:
        from mcp_atlassian_with_bitbucket_and_privacy.utils.io import (
            unsafe_path_reason,
        )

        reason = unsafe_path_reason(raw, frozenset({"c:"}), windows=True)
        assert reason == "reserved device name"

    @pytest.mark.parametrize("raw", ["console.txt", "nullable", "com10", "a/lpt.txt"])
    def test_names_that_only_resemble_devices_pass(self, raw: str) -> None:
        from mcp_atlassian_with_bitbucket_and_privacy.utils.io import (
            unsafe_path_reason,
        )

        assert unsafe_path_reason(raw, frozenset({"c:"}), windows=True) is None

    def test_reserved_device_names_are_ordinary_names_on_posix(self) -> None:
        from mcp_atlassian_with_bitbucket_and_privacy.utils.io import (
            unsafe_path_reason,
        )

        assert unsafe_path_reason("nul", frozenset(), windows=False) is None

    def test_unc_root_allows_its_own_share_only(self) -> None:
        from mcp_atlassian_with_bitbucket_and_privacy.utils.io import (
            unsafe_path_reason,
        )

        drives = frozenset({r"\\files\data"})
        assert (
            unsafe_path_reason(r"\\FILES\Data\sub\x.txt", drives, windows=True) is None
        )
        assert unsafe_path_reason(r"\\evil\data\x.txt", drives, windows=True)
        assert unsafe_path_reason(r"\\files\other\x.txt", drives, windows=True)


class TestValidateSafePathNetworkForms:
    """validate_safe_path refuses UNC and device paths before touching the OS."""

    @pytest.mark.parametrize(
        "raw",
        [
            r"\\attacker\share\x.txt",
            r"\\?\UNC\attacker\share\x.txt",
            r"\\.\pipe\name",
            r"\\attacker@8080\DavWWWRoot\x.txt",
        ],
    )
    def test_unc_refused_without_resolving(
        self, raw: str, tmp_path: Path, resolve_guard: list[str]
    ) -> None:
        with pytest.raises(ValueError, match="Path traversal detected"):
            validate_safe_path(raw, base_dir=tmp_path)
        assert not any(raw in seen for seen in resolve_guard)

    @pytest.mark.skipif(os.name != "nt", reason="Windows path forms")
    @pytest.mark.parametrize(
        "raw",
        [
            "//attacker/share/x.txt",
            r"\??\UNC\attacker\share\x.txt",
            "Z:x.txt",
            "x.txt:stream",
            "sub/x.txt::$DATA",
        ],
    )
    def test_windows_forms_refused_without_resolving(
        self, raw: str, tmp_path: Path, resolve_guard: list[str]
    ) -> None:
        with pytest.raises(ValueError, match="Path traversal detected"):
            validate_safe_path(raw, base_dir=tmp_path)

    @pytest.mark.skipif(os.name != "nt", reason="Windows path forms")
    def test_other_drive_refused_without_resolving(
        self, tmp_path: Path, resolve_guard: list[str]
    ) -> None:
        other = "Y" if tmp_path.drive.upper() != "Y:" else "X"
        with pytest.raises(ValueError, match="Path traversal detected"):
            validate_safe_path(f"{other}:\\x.txt", base_dir=tmp_path)
        assert not any(seen.startswith(f"{other}:") for seen in resolve_guard)

    @pytest.mark.skipif(os.name != "nt", reason="Windows path forms")
    def test_absolute_path_on_root_drive_still_accepted(self, tmp_path: Path) -> None:
        target = tmp_path / "ok.txt"
        assert validate_safe_path(str(target), base_dir=tmp_path) == target.resolve()
        assert (
            validate_safe_path(str(target).replace("\\", "/"), base_dir=tmp_path)
            == target.resolve()
        )

    @pytest.mark.skipif(os.name != "nt", reason="Windows path forms")
    def test_drive_letter_written_by_operator_is_not_another_drive(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A root on a mapped/subst drive resolves elsewhere; its letter stays valid."""
        monkeypatch.setenv("MCP_ATLASSIAN_FILES_DIR", r"Q:\proj")
        with pytest.raises(ValueError) as excinfo:
            validate_safe_path(r"Q:\proj\a.txt", base_dir=tmp_path)
        assert "another drive" not in str(excinfo.value)

    def test_open_confined_refuses_unc(self, tmp_path: Path) -> None:
        from mcp_atlassian_with_bitbucket_and_privacy.utils.io import open_confined

        with pytest.raises(ValueError, match="Path traversal detected"):
            open_confined(r"\\attacker\share\x.txt", "rb", base_dir=tmp_path)


# --- File root boundary (remote transports) -----------------------------------


@pytest.fixture(autouse=True)
def _isolate_files_dir():
    """Override the suite-wide fixture: these tests check the real default.

    Every test here points HOME at a temporary directory instead.
    """
    from mcp_atlassian_with_bitbucket_and_privacy.utils import io as io_mod

    yield
    io_mod.set_remote_transport(False)


@pytest.fixture
def reset_file_root(monkeypatch: pytest.MonkeyPatch):
    """Isolate the module-level transport flag and the files-dir env var."""
    from mcp_atlassian_with_bitbucket_and_privacy.utils import io as io_mod

    monkeypatch.delenv(io_mod.FILES_DIR_ENV, raising=False)
    io_mod.set_remote_transport(False)
    yield io_mod
    io_mod.set_remote_transport(False)


class TestFileRoot:
    """The file-path boundary is explicit on remote transports, cwd on stdio."""

    def test_stdio_default_is_cwd(self, reset_file_root, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        assert reset_file_root.get_file_root() == tmp_path.resolve()

    def test_env_overrides_cwd(self, reset_file_root, tmp_path, monkeypatch):
        files = tmp_path / "files"
        monkeypatch.setenv(reset_file_root.FILES_DIR_ENV, str(files))
        assert reset_file_root.get_file_root() == files.resolve()

    def test_remote_default_is_dedicated_dir(
        self, reset_file_root, tmp_path, monkeypatch
    ):
        home = tmp_path / "home"
        monkeypatch.setattr(reset_file_root, "_home_dir", lambda: home)
        monkeypatch.setattr(
            reset_file_root,
            "default_files_dir",
            lambda: home / ".mcp-atlassian-with-bitbucket-and-privacy" / "files",
        )
        monkeypatch.chdir(tmp_path)
        root = reset_file_root.configure_file_root_for_transport("streamable-http")
        assert (
            root
            == (home / ".mcp-atlassian-with-bitbucket-and-privacy" / "files").resolve()
        )
        assert root.is_dir()

    @pytest.mark.security_regression
    def test_remote_transport_from_root_cwd_does_not_expose_host_files(
        self, reset_file_root, tmp_path, monkeypatch
    ):
        """cwd=/ (systemd system unit default) must not widen the boundary."""
        monkeypatch.setenv("HOME", str(tmp_path / "home"))
        monkeypatch.chdir("/")
        root = reset_file_root.configure_file_root_for_transport("sse")
        with pytest.raises(ValueError, match="Path traversal detected"):
            validate_safe_path("/etc/hostname")
        # A relative path lands in the dedicated directory, not under /.
        assert validate_safe_path("etc/hostname") == root / "etc" / "hostname"

    @pytest.mark.security_regression
    def test_remote_transport_from_home_cwd_does_not_expose_dotfiles(
        self, reset_file_root, tmp_path, monkeypatch
    ):
        home = tmp_path / "home"
        home.mkdir()
        (home / ".env").write_text("SECRET=1")
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.chdir(home)
        root = reset_file_root.configure_file_root_for_transport("streamable-http")
        with pytest.raises(ValueError, match="Path traversal detected"):
            validate_safe_path(str(home / ".env"))
        assert validate_safe_path(".env") == root / ".env"

    @pytest.mark.parametrize("wide", ["root", "home"])
    def test_remote_transport_refuses_wide_files_dir(
        self, reset_file_root, tmp_path, monkeypatch, wide
    ):
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setattr(reset_file_root, "_home_dir", lambda: home)
        target = "/" if wide == "root" else str(home)
        monkeypatch.setenv(reset_file_root.FILES_DIR_ENV, target)
        with pytest.raises(ValueError, match="filesystem root or home"):
            reset_file_root.configure_file_root_for_transport("streamable-http")

    def test_stdio_keeps_wide_cwd(self, reset_file_root, monkeypatch):
        """Local stdio clients often start the server from / — unchanged."""
        monkeypatch.chdir("/")
        root = reset_file_root.configure_file_root_for_transport("stdio")
        assert root == Path("/").resolve()
        # /etc is a symlink on macOS, and validate_safe_path resolves symlinks.
        assert validate_safe_path("/etc/hostname") == Path("/etc/hostname").resolve()

    @pytest.mark.security_regression
    @pytest.mark.parametrize("wide", ["root", "home"])
    def test_stdio_warns_about_wide_root(
        self, reset_file_root, tmp_path, monkeypatch, caplog, wide
    ):
        """stdio keeps a wide root (no behaviour change) but says so at start."""
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setattr(reset_file_root, "_home_dir", lambda: home)
        monkeypatch.chdir("/" if wide == "root" else home)
        with caplog.at_level("WARNING"):
            root = reset_file_root.configure_file_root_for_transport("stdio")
        assert root == (Path("/") if wide == "root" else home).resolve()
        assert reset_file_root.FILES_DIR_ENV in caplog.text

    def test_stdio_narrow_root_does_not_warn(
        self, reset_file_root, tmp_path, monkeypatch, caplog
    ):
        monkeypatch.chdir(tmp_path)
        with caplog.at_level("WARNING"):
            reset_file_root.configure_file_root_for_transport("stdio")
        assert reset_file_root.FILES_DIR_ENV not in caplog.text

    def test_is_in_cwd_root(self, reset_file_root, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        assert reset_file_root.is_in_cwd_root("victim.py")
        assert reset_file_root.is_in_cwd_root(tmp_path / "victim.py")
        assert not reset_file_root.is_in_cwd_root(tmp_path / "sub" / "victim.py")


# --- open_confined: the opened file is the validated file ----------------------


@pytest.fixture
def boundary(tmp_path: Path):
    base = tmp_path / "base"
    (base / "sub").mkdir(parents=True)
    (base / "sub" / "in.txt").write_text("inside")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "in.txt").write_text("SECRET")
    return base, outside


def _swap_after_validation(monkeypatch, swap):
    """Run ``swap`` right after validate_safe_path passes (the race window)."""
    from mcp_atlassian_with_bitbucket_and_privacy.utils import io as io_mod

    original = io_mod.validate_safe_path

    def validate_then_swap(*args, **kwargs):
        result = original(*args, **kwargs)
        swap()
        return result

    monkeypatch.setattr(io_mod, "validate_safe_path", validate_then_swap)


def _cannot_open_a_directory(monkeypatch):
    """Make ``os.open`` refuse directories, as Windows does."""
    real_open = os.open

    def windows_open(path, flags, mode=0o777, *, dir_fd=None):
        if os.path.isdir(path):
            raise PermissionError(13, "Permission denied", str(path))
        return real_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", windows_open)


def _symlink_or_skip(link: Path, target: Path, *, directory: bool = False) -> None:
    try:
        link.symlink_to(target, target_is_directory=directory)
    except OSError as exc:
        if getattr(exc, "winerror", None) == 1314:
            pytest.skip("This Windows process lacks permission to create symlinks")
        raise


class TestOpenConfined:
    def test_reads_file_inside_boundary(self, boundary):
        from mcp_atlassian_with_bitbucket_and_privacy.utils.io import open_confined

        base, _ = boundary
        with open_confined(base / "sub" / "in.txt", "rb", base_dir=base) as f:
            assert f.read() == b"inside"
            assert f.name == str((base / "sub" / "in.txt").resolve())

    def test_writes_file_inside_boundary(self, boundary):
        from mcp_atlassian_with_bitbucket_and_privacy.utils.io import open_confined

        base, _ = boundary
        with open_confined(base / "sub" / "new.bin", "wb", base_dir=base) as f:
            f.write(b"data")
        assert (base / "sub" / "new.bin").read_bytes() == b"data"

    @pytest.mark.security_regression
    @pytest.mark.parametrize("mode", ["rb", "wb"])
    def test_directory_swapped_to_symlink_is_refused(self, boundary, monkeypatch, mode):
        from mcp_atlassian_with_bitbucket_and_privacy.utils.io import open_confined

        base, outside = boundary

        def swap():
            (base / "sub" / "in.txt").unlink()
            (base / "sub").rmdir()
            _symlink_or_skip(base / "sub", outside, directory=True)

        _swap_after_validation(monkeypatch, swap)
        with pytest.raises(ValueError, match="outside"):
            open_confined(base / "sub" / "in.txt", mode, base_dir=base)
        assert (outside / "in.txt").read_text() == "SECRET"

    @pytest.mark.security_regression
    @pytest.mark.parametrize("mode", ["rb", "wb"])
    def test_file_swapped_to_symlink_is_refused(self, boundary, monkeypatch, mode):
        from mcp_atlassian_with_bitbucket_and_privacy.utils.io import open_confined

        base, outside = boundary
        target = base / "sub" / "in.txt"

        def swap():
            target.unlink()
            _symlink_or_skip(target, outside / "in.txt")

        _swap_after_validation(monkeypatch, swap)
        with pytest.raises(ValueError):
            open_confined(target, mode, base_dir=base)
        assert (outside / "in.txt").read_text() == "SECRET"

    def test_directory_is_not_opened_as_file(self, boundary):
        from mcp_atlassian_with_bitbucket_and_privacy.utils.io import open_confined

        base, _ = boundary
        with pytest.raises(ValueError):
            open_confined(base / "sub", "rb", base_dir=base)

    def test_traversal_still_rejected(self, boundary):
        from mcp_atlassian_with_bitbucket_and_privacy.utils.io import open_confined

        base, _ = boundary
        with pytest.raises(ValueError, match="Path traversal"):
            open_confined(base / ".." / "outside" / "in.txt", "rb", base_dir=base)

    def test_opens_file_where_a_directory_cannot_be_opened(self, boundary, monkeypatch):
        """A platform that cannot open a directory (Windows) still opens the file."""
        base, _ = boundary
        _cannot_open_a_directory(monkeypatch)
        from mcp_atlassian_with_bitbucket_and_privacy.utils.io import open_confined

        with open_confined(base / "sub" / "in.txt", "rb", base_dir=base) as f:
            assert f.read() == b"inside"

    @pytest.mark.security_regression
    def test_symlink_is_refused_where_a_directory_cannot_be_opened(
        self, boundary, monkeypatch
    ):
        """The fallback keeps refusing a symlink when no directory is opened."""
        base, outside = boundary
        target = base / "sub" / "in.txt"
        _cannot_open_a_directory(monkeypatch)
        from mcp_atlassian_with_bitbucket_and_privacy.utils.io import open_confined

        def swap():
            target.unlink()
            _symlink_or_skip(target, outside / "in.txt")

        _swap_after_validation(monkeypatch, swap)
        with pytest.raises(ValueError):
            open_confined(target, "rb", base_dir=base)
        assert (outside / "in.txt").read_text() == "SECRET"

    @pytest.mark.security_regression
    @pytest.mark.skipif(
        os.open not in os.supports_dir_fd, reason="needs dir_fd support"
    )
    def test_unopenable_directory_is_an_error_where_dir_fd_is_supported(
        self, boundary, monkeypatch
    ):
        """With dir_fd support, a directory that cannot be opened is not
        downgraded to the path-based open."""
        base, _ = boundary
        from mcp_atlassian_with_bitbucket_and_privacy.utils import io as io_mod

        real_open = os.open

        def refusing_open(path, flags, mode=0o777, *, dir_fd=None):
            if dir_fd is None and os.path.isdir(path):
                raise PermissionError(13, "Permission denied", str(path))
            return real_open(path, flags, mode, dir_fd=dir_fd)

        monkeypatch.setattr(io_mod.os, "open", refusing_open)
        monkeypatch.setattr(
            io_mod.os, "supports_dir_fd", os.supports_dir_fd | {refusing_open}
        )
        with pytest.raises(PermissionError):
            io_mod.open_confined(base / "sub" / "in.txt", "rb", base_dir=base)

    @pytest.mark.security_regression
    @pytest.mark.skipif(
        os.open not in os.supports_dir_fd, reason="needs dir_fd support"
    )
    @pytest.mark.parametrize("mode", ["rb", "wb"])
    def test_parent_swapped_back_during_the_check_is_refused(
        self, boundary, monkeypatch, mode
    ):
        """A parent that is a symlink when opened and a directory when checked
        does not let the open reach the symlink's target."""
        base, outside = boundary
        from mcp_atlassian_with_bitbucket_and_privacy.utils import io as io_mod

        sub, saved = base / "sub", base / "sub-saved"

        def to_link():
            sub.rename(saved)
            sub.symlink_to(outside, target_is_directory=True)

        def to_dir():
            sub.unlink()
            saved.rename(sub)

        real_realpath = os.path.realpath
        armed = {"on": False}

        def swapping_realpath(path, *args, **kwargs):
            if not armed["on"]:
                return real_realpath(path, *args, **kwargs)
            armed["on"] = False
            to_dir()
            try:
                return real_realpath(path, *args, **kwargs)
            finally:
                to_link()

        def arm():
            to_link()
            armed["on"] = True

        _swap_after_validation(monkeypatch, arm)
        monkeypatch.setattr(io_mod.os.path, "realpath", swapping_realpath)
        try:
            with pytest.raises(ValueError):
                with io_mod.open_confined(sub / "in.txt", mode, base_dir=base) as f:
                    if mode == "rb":
                        f.read()
                    else:
                        f.write(b"overwritten")
        finally:
            if sub.is_symlink():
                to_dir()
        assert (outside / "in.txt").read_text() == "SECRET"
