"""Deferred credential resolution via external commands."""

from __future__ import annotations

import logging
import ntpath
import os
import shlex
import subprocess
import threading
from collections.abc import Callable
from typing import Any

from mcp_atlassian_with_bitbucket_and_privacy.utils.urls import is_atlassian_cloud_url

logger = logging.getLogger("mcp-atlassian.utils.credential_command")

COMMAND_ENV_MAP: dict[str, str] = {
    "JIRA_API_TOKEN_COMMAND": "JIRA_API_TOKEN",
    "JIRA_PERSONAL_TOKEN_COMMAND": "JIRA_PERSONAL_TOKEN",
    "CONFLUENCE_API_TOKEN_COMMAND": "CONFLUENCE_API_TOKEN",
    "CONFLUENCE_PERSONAL_TOKEN_COMMAND": "CONFLUENCE_PERSONAL_TOKEN",
}

_SERVICE_COMMANDS: dict[str, tuple[str, ...]] = {
    "jira": (
        "JIRA_API_TOKEN_COMMAND",
        "JIRA_PERSONAL_TOKEN_COMMAND",
    ),
    "confluence": (
        "CONFLUENCE_API_TOKEN_COMMAND",
        "CONFLUENCE_PERSONAL_TOKEN_COMMAND",
    ),
}

_DEFAULT_TIMEOUT = 30


def _parse_command(
    command: str, command_var: str, *, is_windows: bool | None = None
) -> str | list[str]:
    """Parse a credential command into a form ``subprocess.run`` accepts.

    On Windows the raw string is returned so that ``CreateProcess`` applies the
    platform's native argument rules; ``shlex`` does not implement them and
    would leave quote characters inside the arguments. On POSIX the command is
    split with ``shlex``. Neither form uses a shell.

    Args:
        command: Configured command line.
        command_var: Name of the environment variable holding *command*, used
            in error messages.
        is_windows: Whether to use Windows argument rules. Defaults to the
            current platform; injected by tests.

    Returns:
        The raw command string on Windows, otherwise the split arguments.

    Raises:
        ValueError: If the command is empty or, on POSIX, quoted incorrectly.
    """
    empty_message = f"Credential command in {command_var} is empty"
    if not command.strip():
        raise ValueError(empty_message)
    if is_windows is None:
        is_windows = os.name == "nt"
    if is_windows:
        return command

    try:
        arguments = shlex.split(command)
    except ValueError as exc:
        message = f"Credential command in {command_var} has invalid quoting"
        raise ValueError(message) from exc
    if not arguments:
        raise ValueError(empty_message)
    return arguments


_EXECUTABLE_EXTENSIONS = (".exe", ".com")
_SCRIPT_EXTENSIONS = (".bat", ".cmd")


def _is_windows_absolute(path: str) -> bool:
    """Check for a drive-qualified or UNC path that does not depend on the cwd."""
    drive, rest = ntpath.splitdrive(path)
    return bool(drive) and rest.startswith(("\\", "/"))


def _windows_program(command: str, command_var: str) -> str:
    """Return the program token that ``CreateProcess`` takes from *command*."""
    stripped = command.lstrip()
    if stripped.startswith('"'):
        end = stripped.find('"', 1)
        if end == -1:
            message = f"Credential command in {command_var} has unbalanced quotes"
            raise ValueError(message)
        return stripped[1:end]
    return stripped.split(None, 1)[0]


def _resolve_windows_executable(
    command: str,
    command_var: str,
    *,
    path_env: str,
    cwd: str,
    is_file: Callable[[str], bool],
) -> str:
    """Resolve the program of a Windows credential command without the cwd.

    ``CreateProcess`` looks for a program name without a directory in the
    current directory first. For a stdio server that directory is chosen by the
    MCP client and can be an untrusted repository, so a planted executable
    would run instead of the configured helper. The program is therefore
    resolved here and passed as an absolute path.

    A bare name is searched only in the absolute ``PATH`` entries other than the
    current directory. A name with a directory part must be absolute.

    Args:
        command: Configured command line.
        command_var: Name of the environment variable holding *command*, used
            in error messages.
        path_env: Value of the ``PATH`` variable.
        cwd: Current working directory, excluded from the search.
        is_file: Predicate telling whether a candidate exists as a file.

    Returns:
        Absolute path of the executable.

    Raises:
        ValueError: If the program is relative or cannot be found.
    """
    program = _windows_program(command, command_var)
    if ntpath.splitext(program)[1].lower() in _SCRIPT_EXTENSIONS:
        # Windows starts a script through ``cmd.exe``, which looks the program
        # up again with the current directory first.
        message = (
            f"Credential command in {command_var} starts a batch script; "
            "start it explicitly with an absolute `cmd /c` path or use an "
            "executable"
        )
        raise ValueError(message)

    def candidates(path: str) -> list[str]:
        if ntpath.splitext(path)[1].lower() in _EXECUTABLE_EXTENSIONS:
            return [path]
        return [path + ext for ext in _EXECUTABLE_EXTENSIONS]

    if any(char in program for char in "\\/:"):
        if not _is_windows_absolute(program):
            message = (
                f"Credential command in {command_var} uses a relative program "
                "path; use an absolute path or a program name found on PATH"
            )
            raise ValueError(message)
        search = candidates(program)
    else:
        working_directory = ntpath.normcase(ntpath.normpath(cwd))
        search = []
        for entry in path_env.split(";"):
            entry = entry.strip().strip('"')
            if not entry or not _is_windows_absolute(entry):
                continue
            if ntpath.normcase(ntpath.normpath(entry)) == working_directory:
                continue
            search.extend(ntpath.join(entry, name) for name in candidates(program))

    for path in search:
        if is_file(path):
            return path
    message = (
        f"Credential command in {command_var} could not be started: the program "
        "was not found on PATH (the current directory is not searched); "
        "use an absolute path"
    )
    raise ValueError(message)


def deferred_pat_outranks(
    service: str, *, is_cloud: bool, auth_type: str | None
) -> bool:
    """Check whether a deferred personal token beats an already-loaded config.

    ``JiraConfig.from_env`` and ``ConfluenceConfig.from_env`` prefer a personal
    access token over OAuth and Basic auth on Server/Data Center. A deferred
    personal token is invisible to them at startup, so a lower-priority auth
    type can load instead. This reports that case so the deferred command wins.

    Args:
        service: Service name (``"jira"`` or ``"confluence"``).
        is_cloud: Whether the loaded configuration targets Atlassian Cloud.
        auth_type: Auth type of the loaded configuration.

    Returns:
        ``True`` when a pending personal token command should take precedence.
    """
    if service not in _SERVICE_COMMANDS or is_cloud or auth_type == "pat":
        return False

    prefix = service.upper()
    return bool(os.getenv(f"{prefix}_PERSONAL_TOKEN_COMMAND")) and not os.getenv(
        f"{prefix}_PERSONAL_TOKEN"
    )


class CredentialCommandResolver:
    """Resolve credentials produced by configured commands exactly once."""

    def __init__(self, *, is_windows: bool | None = None) -> None:
        """Initialize a resolver.

        Args:
            is_windows: Optional platform override for deterministic tests. When
                omitted, command parsing follows the current operating system.
        """
        self._resolved_services: set[str] = set()
        self._is_windows = is_windows
        self._service_locks = {
            service: threading.Lock() for service in _SERVICE_COMMANDS
        }

    def has_deferred_credentials(self, service: str) -> bool:
        """Check whether a service has a viable deferred credential.

        This method never executes a command. Cloud API-token commands require
        the matching username, while Server/Data Center can also use a deferred
        personal token.

        Args:
            service: Service name (``"jira"`` or ``"confluence"``).

        Returns:
            ``True`` when the remaining static configuration is sufficient.
        """
        if service not in _SERVICE_COMMANDS:
            return False

        prefix = service.upper()
        url = os.getenv(f"{prefix}_URL")
        if not url:
            return False

        username = os.getenv(f"{prefix}_USERNAME")
        api_token_is_deferred = bool(
            os.getenv(f"{prefix}_API_TOKEN_COMMAND")
        ) and not bool(os.getenv(f"{prefix}_API_TOKEN"))
        personal_token_is_deferred = bool(
            os.getenv(f"{prefix}_PERSONAL_TOKEN_COMMAND")
        ) and not bool(os.getenv(f"{prefix}_PERSONAL_TOKEN"))

        if is_atlassian_cloud_url(url):
            return bool(username and api_token_is_deferred)
        return personal_token_is_deferred or bool(username and api_token_is_deferred)

    def resolve(self, service: str) -> None:
        """Run all pending credential commands for a service.

        Commands run without an implicit shell and with standard input closed,
        so they cannot consume the MCP stdio transport. Results become visible
        only after every pending command succeeds, and a failed attempt can be
        retried.

        Args:
            service: Service name (``"jira"`` or ``"confluence"``).

        Raises:
            ValueError: If the service or command configuration is invalid, or
                if a command fails, times out, or returns empty output.
        """
        if service not in _SERVICE_COMMANDS:
            message = f"Unsupported credential service: {service}"
            raise ValueError(message)

        with self._service_locks[service]:
            if service in self._resolved_services:
                return

            timeout = self._get_timeout()
            resolved_credentials: dict[str, str] = {}

            for command_var in _SERVICE_COMMANDS[service]:
                target_var = COMMAND_ENV_MAP[command_var]
                command = os.getenv(command_var)
                if not command or os.getenv(target_var):
                    continue

                arguments = _parse_command(
                    command, command_var, is_windows=self._is_windows
                )

                extra: dict[str, Any] = {}
                if os.name == "nt" if self._is_windows is None else self._is_windows:
                    extra["executable"] = _resolve_windows_executable(
                        command,
                        command_var,
                        path_env=os.environ.get("PATH", ""),
                        cwd=os.getcwd(),
                        is_file=os.path.isfile,
                    )
                    # Also stops the helper and the programs it starts (for
                    # example behind ``cmd /c``) from searching the cwd first.
                    extra["env"] = {
                        **os.environ,
                        "NoDefaultCurrentDirectoryInExePath": "1",
                    }

                logger.debug("Resolving %s via %s", target_var, command_var)
                try:
                    result = subprocess.run(  # noqa: S603
                        arguments,
                        **extra,
                        shell=False,
                        # Never let a helper read the MCP stdio transport.
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        timeout=timeout,
                    )
                except subprocess.TimeoutExpired as exc:
                    message = (
                        f"Credential command for {target_var} (from {command_var}) "
                        f"timed out after {timeout}s"
                    )
                    raise ValueError(message) from exc
                except OSError as exc:
                    message = (
                        f"Credential command configured by {command_var} "
                        "could not be started"
                    )
                    raise ValueError(message) from exc

                if result.returncode != 0:
                    message = (
                        f"Credential command for {target_var} (from {command_var}) "
                        f"failed with exit code {result.returncode}"
                    )
                    raise ValueError(message)

                credential = result.stdout.strip()
                if not credential:
                    message = (
                        f"Credential command for {target_var} (from {command_var}) "
                        "returned empty output"
                    )
                    raise ValueError(message)
                resolved_credentials[target_var] = credential

            os.environ.update(resolved_credentials)
            self._resolved_services.add(service)
            for target_var in resolved_credentials:
                logger.info("Resolved %s from its configured command", target_var)

    @staticmethod
    def _get_timeout() -> int:
        raw_timeout = os.getenv(
            "CREDENTIAL_COMMAND_TIMEOUT",
            str(_DEFAULT_TIMEOUT),
        )
        try:
            timeout = int(raw_timeout)
        except ValueError as exc:
            raise ValueError(
                "CREDENTIAL_COMMAND_TIMEOUT must be a positive integer"
            ) from exc
        if timeout <= 0:
            raise ValueError("CREDENTIAL_COMMAND_TIMEOUT must be a positive integer")
        return timeout


_resolver = CredentialCommandResolver()


def get_resolver() -> CredentialCommandResolver:
    """Return the process-wide credential command resolver.

    Returns:
        The shared resolver instance.
    """
    return _resolver
