import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).parents[2]


def test_dockerfile_injects_version_before_project_install() -> None:
    lines = (ROOT / "Dockerfile").read_text().splitlines()

    arg_index = lines.index("ARG VERSION")
    copy_index = lines.index("COPY . /app")
    rewrite_index = next(i for i, line in enumerate(lines) if "sed -i" in line)
    install_indices = [
        i for i, line in enumerate(lines) if "uv sync" in line and "--no-dev" in line
    ]

    assert arg_index < copy_index < rewrite_index < install_indices[-1]
    assert 'fallback-version = \\"0.0.0\\"' in lines[rewrite_index]
    assert 'fallback-version = \\"$VERSION\\"' in lines[rewrite_index]


def test_docker_workflow_passes_version_and_guards_manual_tag() -> None:
    workflow = (ROOT / ".github" / "workflows" / "docker-publish.yml").read_text()

    assert "VERSION=${{ steps.meta.outputs.version }}" in workflow
    assert (
        "github.event_name == 'workflow_dispatch' && github.ref_type == 'branch'"
    ) in workflow


# Settings that default to "off" when they do not reach the container.
_SECURITY_SETTINGS = {
    "MCP_ATLASSIAN_IDENTITY_PRIVACY_MODE": "pseudonymize",
    "JIRA_PROJECTS_FILTER": "ALLOWED",
    "CONFLUENCE_SPACES_FILTER": "SPACE",
    "ENABLED_TOOLS": "jira_get_issue",
    "MCP_ALLOWED_URL_DOMAINS": "example.com",
}


def _compose_service() -> dict[str, Any]:
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
    (service,) = compose["services"].values()
    return dict(service)


def test_compose_passes_the_whole_env_file() -> None:
    service = _compose_service()
    env_files = [
        entry["path"] if isinstance(entry, dict) else entry
        for entry in service["env_file"]
    ]
    assert ".env" in env_files
    # An environment entry would take precedence over the file.
    for name in _SECURITY_SETTINGS:
        assert name not in service["environment"]
    assert service["environment"]["HOST"] == "0.0.0.0"


def _compose_environment(tmp_path: Path, env_file: str) -> dict[str, str]:
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker is not installed")
    version = subprocess.run(  # noqa: S603 - fixed arguments
        [docker, "compose", "version"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if version.returncode != 0:
        pytest.skip("docker compose is not available")
    shutil.copy(ROOT / "docker-compose.yml", tmp_path / "docker-compose.yml")
    (tmp_path / ".env").write_text(env_file, encoding="utf-8")
    result = subprocess.run(  # noqa: S603 - fixed arguments
        [docker, "compose", "config", "--format", "json"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr.strip()[:300]
    (service,) = json.loads(result.stdout)["services"].values()
    return dict(service["environment"])


def test_env_example_is_a_valid_env_file() -> None:
    """The compose header tells users to copy .env.example to .env."""
    for number, line in enumerate(
        (ROOT / ".env.example").read_text(encoding="utf-8").splitlines(), 1
    ):
        assert not line.startswith(("<<<<<<<", "=======", ">>>>>>>")), number
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            name = stripped.split("=", 1)[0]
            assert name.isidentifier(), (number, line)
            # Only placeholders are active; everything else stays opt-in.
            assert name.endswith(("_URL", "_USERNAME", "_API_TOKEN")), (number, line)


def test_compose_accepts_env_example_as_env_file(tmp_path: Path) -> None:
    env_example = (ROOT / ".env.example").read_text(encoding="utf-8")
    environment = _compose_environment(tmp_path, env_example)
    assert "MCP_VERY_VERBOSE" not in environment
    assert environment["MCP_VERBOSE"] == "false"
    assert environment["HOST"] == "0.0.0.0"


def test_compose_settings_from_env_file_reach_the_container(tmp_path: Path) -> None:
    environment = _compose_environment(
        tmp_path,
        "".join(f"{name}={value}\n" for name, value in _SECURITY_SETTINGS.items())
        + "HOST=127.0.0.1\n",
    )
    for name, value in _SECURITY_SETTINGS.items():
        assert environment[name] == value
    assert environment["HOST"] == "0.0.0.0"
