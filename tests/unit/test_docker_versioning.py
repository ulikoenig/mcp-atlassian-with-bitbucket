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


def test_compose_settings_from_env_file_reach_the_container(tmp_path: Path) -> None:
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker is not installed")
    shutil.copy(ROOT / "docker-compose.yml", tmp_path / "docker-compose.yml")
    (tmp_path / ".env").write_text(
        "".join(f"{name}={value}\n" for name, value in _SECURITY_SETTINGS.items())
        + "HOST=127.0.0.1\n"
    )
    result = subprocess.run(  # noqa: S603 - fixed arguments
        [docker, "compose", "config", "--format", "json"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if result.returncode != 0:
        pytest.skip(f"docker compose config failed: {result.stderr.strip()[:200]}")
    (service,) = json.loads(result.stdout)["services"].values()
    environment = service["environment"]
    for name, value in _SECURITY_SETTINGS.items():
        assert environment[name] == value
    assert environment["HOST"] == "0.0.0.0"
