"""Tests for environment variable utility functions."""

import logging
import os
import subprocess
import sys

import pytest

from mcp_atlassian_with_bitbucket_and_privacy.utils.env import (
    get_regex_env,
    is_env_extended_truthy,
    is_env_ssl_verify,
    is_env_truthy,
)
from mcp_atlassian_with_bitbucket_and_privacy.utils.urls import (
    PATH_UNSAFE_KEY_SAMPLES,
)


class TestIsEnvTruthy:
    """Test the is_env_truthy function."""

    def test_standard_truthy_values(self, monkeypatch):
        """Test standard truthy values: 'true', '1', 'yes'."""
        truthy_values = ["true", "1", "yes"]

        for value in truthy_values:
            monkeypatch.setenv("TEST_VAR", value)
            assert is_env_truthy("TEST_VAR") is True

        # Test uppercase variants
        for value in truthy_values:
            monkeypatch.setenv("TEST_VAR", value.upper())
            assert is_env_truthy("TEST_VAR") is True

        # Test mixed case variants
        for value in truthy_values:
            monkeypatch.setenv("TEST_VAR", value.capitalize())
            assert is_env_truthy("TEST_VAR") is True

    def test_standard_falsy_values(self, monkeypatch):
        """Test that standard falsy values return False."""
        falsy_values = ["false", "0", "no", "", "invalid", "y", "on"]

        for value in falsy_values:
            monkeypatch.setenv("TEST_VAR", value)
            assert is_env_truthy("TEST_VAR") is False

    def test_unset_variable_with_default(self, monkeypatch):
        """Test behavior when variable is unset with various defaults."""
        monkeypatch.delenv("TEST_VAR", raising=False)

        # Default empty string
        assert is_env_truthy("TEST_VAR") is False

        # Default truthy value
        assert is_env_truthy("TEST_VAR", "true") is True
        assert is_env_truthy("TEST_VAR", "1") is True
        assert is_env_truthy("TEST_VAR", "yes") is True

        # Default falsy value
        assert is_env_truthy("TEST_VAR", "false") is False
        assert is_env_truthy("TEST_VAR", "0") is False

    def test_empty_string_environment_variable(self, monkeypatch):
        """Test behavior when environment variable is set to empty string."""
        monkeypatch.setenv("TEST_VAR", "")
        assert is_env_truthy("TEST_VAR") is False


class TestIsEnvExtendedTruthy:
    """Test the is_env_extended_truthy function."""

    def test_extended_truthy_values(self, monkeypatch):
        """Test extended truthy values: 'true', '1', 'yes', 'y', 'on'."""
        truthy_values = ["true", "1", "yes", "y", "on"]

        for value in truthy_values:
            monkeypatch.setenv("TEST_VAR", value)
            assert is_env_extended_truthy("TEST_VAR") is True

        # Test uppercase variants
        for value in truthy_values:
            monkeypatch.setenv("TEST_VAR", value.upper())
            assert is_env_extended_truthy("TEST_VAR") is True

        # Test mixed case variants
        for value in truthy_values:
            monkeypatch.setenv("TEST_VAR", value.capitalize())
            assert is_env_extended_truthy("TEST_VAR") is True

    def test_extended_falsy_values(self, monkeypatch):
        """Test that extended falsy values return False."""
        falsy_values = ["false", "0", "no", "", "invalid", "off"]

        for value in falsy_values:
            monkeypatch.setenv("TEST_VAR", value)
            assert is_env_extended_truthy("TEST_VAR") is False

    def test_extended_vs_standard_difference(self, monkeypatch):
        """Test that extended truthy accepts 'y' and 'on' while standard doesn't."""
        extended_only_values = ["y", "on"]

        for value in extended_only_values:
            monkeypatch.setenv("TEST_VAR", value)
            # Extended should be True
            assert is_env_extended_truthy("TEST_VAR") is True
            # Standard should be False
            assert is_env_truthy("TEST_VAR") is False

    def test_unset_variable_with_default(self, monkeypatch):
        """Test behavior when variable is unset with various defaults."""
        monkeypatch.delenv("TEST_VAR", raising=False)

        # Default empty string
        assert is_env_extended_truthy("TEST_VAR") is False

        # Default truthy values
        assert is_env_extended_truthy("TEST_VAR", "true") is True
        assert is_env_extended_truthy("TEST_VAR", "y") is True
        assert is_env_extended_truthy("TEST_VAR", "on") is True

        # Default falsy value
        assert is_env_extended_truthy("TEST_VAR", "false") is False


class TestIsEnvSslVerify:
    """Test the is_env_ssl_verify function."""

    def test_ssl_verify_default_true(self, monkeypatch):
        """Test that SSL verification defaults to True when unset."""
        monkeypatch.delenv("TEST_VAR", raising=False)
        assert is_env_ssl_verify("TEST_VAR") is True

    def test_ssl_verify_explicit_false_values(self, monkeypatch):
        """Test that SSL verification is False only for explicit false values."""
        false_values = ["false", "0", "no"]

        for value in false_values:
            monkeypatch.setenv("TEST_VAR", value)
            assert is_env_ssl_verify("TEST_VAR") is False

        # Test uppercase variants
        for value in false_values:
            monkeypatch.setenv("TEST_VAR", value.upper())
            assert is_env_ssl_verify("TEST_VAR") is False

        # Test mixed case variants
        for value in false_values:
            monkeypatch.setenv("TEST_VAR", value.capitalize())
            assert is_env_ssl_verify("TEST_VAR") is False

    def test_ssl_verify_truthy_and_other_values(self, monkeypatch):
        """Test that SSL verification is True for truthy and other values."""
        truthy_values = ["true", "1", "yes", "y", "on", "enable", "enabled", "anything"]

        for value in truthy_values:
            monkeypatch.setenv("TEST_VAR", value)
            assert is_env_ssl_verify("TEST_VAR") is True

    def test_ssl_verify_custom_default(self, monkeypatch):
        """Test SSL verification with custom defaults."""
        monkeypatch.delenv("TEST_VAR", raising=False)

        # Custom default true
        assert is_env_ssl_verify("TEST_VAR", "true") is True

        # Custom default false
        assert is_env_ssl_verify("TEST_VAR", "false") is False

        # Custom default other value
        assert is_env_ssl_verify("TEST_VAR", "anything") is True

    def test_ssl_verify_empty_string(self, monkeypatch):
        """Test SSL verification when set to empty string."""
        monkeypatch.setenv("TEST_VAR", "")
        # Empty string is not in the false values, so should be True
        assert is_env_ssl_verify("TEST_VAR") is True


class TestEdgeCases:
    """Test edge cases and special scenarios."""

    def test_whitespace_handling(self, monkeypatch):
        """Test that whitespace in values is not stripped."""
        # Values with leading/trailing whitespace should not match
        monkeypatch.setenv("TEST_VAR", " true ")
        assert is_env_truthy("TEST_VAR") is False
        assert is_env_extended_truthy("TEST_VAR") is False

        monkeypatch.setenv("TEST_VAR", " false ")
        assert is_env_ssl_verify("TEST_VAR") is True  # Not in false values

    def test_special_characters(self, monkeypatch):
        """Test behavior with special characters."""
        special_values = ["true!", "@yes", "1.0", "y,", "on;"]

        for value in special_values:
            monkeypatch.setenv("TEST_VAR", value)
            assert is_env_truthy("TEST_VAR") is False
            assert is_env_extended_truthy("TEST_VAR") is False
            assert is_env_ssl_verify("TEST_VAR") is True  # Not in false values

    def test_unicode_values(self, monkeypatch):
        """Test behavior with unicode values."""
        unicode_values = ["truë", "yés", "1️⃣"]

        for value in unicode_values:
            monkeypatch.setenv("TEST_VAR", value)
            assert is_env_truthy("TEST_VAR") is False
            assert is_env_extended_truthy("TEST_VAR") is False
            assert is_env_ssl_verify("TEST_VAR") is True  # Not in false values

    def test_numeric_string_edge_cases(self, monkeypatch):
        """Test numeric string edge cases."""
        numeric_values = ["01", "1.0", "10", "-1", "2"]

        for value in numeric_values:
            monkeypatch.setenv("TEST_VAR", value)
            if value == "01":
                # "01" is not exactly "1", so should be False
                assert is_env_truthy("TEST_VAR") is False
                assert is_env_extended_truthy("TEST_VAR") is False
            else:
                assert is_env_truthy("TEST_VAR") is False
                assert is_env_extended_truthy("TEST_VAR") is False
            assert is_env_ssl_verify("TEST_VAR") is True  # Not in false values


class TestGetRegexEnv:
    """Test the get_regex_env function."""

    def test_unset_or_empty_returns_default(self, monkeypatch):
        """Unset and empty values both fall back to the default."""
        monkeypatch.delenv("TEST_PATTERN", raising=False)
        assert get_regex_env("TEST_PATTERN", "^A$") == "^A$"

        monkeypatch.setenv("TEST_PATTERN", "")
        assert get_regex_env("TEST_PATTERN", "^A$") == "^A$"

    def test_valid_pattern_is_returned(self, monkeypatch):
        """A compilable pattern is returned verbatim."""
        monkeypatch.setenv("TEST_PATTERN", r"^[A-Z0-9][A-Z0-9_]*$")
        assert get_regex_env("TEST_PATTERN", "^A$") == r"^[A-Z0-9][A-Z0-9_]*$"

    def test_invalid_pattern_falls_back_with_warning(self, monkeypatch, caplog):
        """An invalid regex is ignored so import-time consumers keep working."""
        monkeypatch.setenv("TEST_PATTERN", "^[A-Z")
        with caplog.at_level(logging.WARNING):
            assert get_regex_env("TEST_PATTERN", "^A$") == "^A$"
        assert "TEST_PATTERN" in caplog.text

    def test_pydantic_unsupported_pattern_falls_back(self, monkeypatch, caplog):
        """Patterns unsupported by Pydantic's regex engine must also fall back."""
        monkeypatch.setenv("TEST_PATTERN", r"(?=A)")
        with caplog.at_level(logging.WARNING):
            assert get_regex_env("TEST_PATTERN", "^A$") == "^A$"
        assert "TEST_PATTERN" in caplog.text


_DEFAULT_ISSUE = r"^[A-Z][A-Z0-9_]+-\d+(?:-\d+)*$"
_DEFAULT_PROJECT = r"^[A-Z][A-Z0-9_]+$"


@pytest.mark.security_regression
class TestGetRegexEnvMustReject:
    """A key pattern override must not accept path-changing values."""

    @pytest.mark.parametrize(
        "loose",
        [
            ".+",
            ".*",
            r"\S+",
            r"[A-Z]+-\d+",  # unanchored: matches inside "A-1/x"
            r"^[A-Z][A-Z0-9_/.]*-\d+$",
            r"^[A-Z0-9_%.]+-\d+$",
            r"^[A-Z][^\s]*$",
            r"^\.\.$|^[A-Z]+$",
            r"^[A-Z][A-Z0-9_?]*-\d+$",
            r"^[A-Z][A-Z0-9_#]*-\d+$",
            r"^[A-Z][A-Z0-9_,]*-\d+$",
            r"^[A-Z][A-Z0-9_\s]*-\d+$",
            r"^[A-Z][A-Z0-9_;]*-\d+$",
            r"^[A-Z]+-\d+$|^[A-Z]+/\d+$",
            r"^[A-Z0-9_]+-[0-9/]+$",
            r"^[A-Z][A-Z0-9_]*-\d+[?#]?$",
            r"^[A-Z][A-Z0-9_:@&=+$]*-\d+$",
        ],
    )
    def test_loose_override_falls_back_to_default(self, monkeypatch, caplog, loose):
        monkeypatch.setenv("TEST_PATTERN", loose)
        with caplog.at_level(logging.ERROR):
            result = get_regex_env(
                "TEST_PATTERN", _DEFAULT_ISSUE, must_reject=PATH_UNSAFE_KEY_SAMPLES
            )
        assert result == _DEFAULT_ISSUE
        assert "TEST_PATTERN" in caplog.text

    @pytest.mark.parametrize(
        "pattern",
        [
            r"^[A-Z0-9][A-Z0-9_]*-\d+(?:-\d+)*$",
            r"^[A-Za-z][A-Za-z0-9_]*-\d+$",
            r"^[A-Z0-9][A-Z0-9_]*$",
            r"^[A-Z]$",
        ],
    )
    def test_tight_override_is_kept(self, monkeypatch, pattern):
        monkeypatch.setenv("TEST_PATTERN", pattern)
        assert (
            get_regex_env(
                "TEST_PATTERN", _DEFAULT_ISSUE, must_reject=PATH_UNSAFE_KEY_SAMPLES
            )
            == pattern
        )

    def test_without_samples_a_loose_pattern_is_returned(self, monkeypatch):
        monkeypatch.setenv("TEST_PATTERN", ".+")
        assert get_regex_env("TEST_PATTERN", _DEFAULT_ISSUE) == ".+"

    @pytest.mark.parametrize("default", [_DEFAULT_ISSUE, _DEFAULT_PROJECT])
    def test_defaults_reject_every_sample(self, monkeypatch, default):
        """The fallback itself must satisfy the check it enforces."""
        monkeypatch.setenv("TEST_PATTERN", default)
        assert (
            get_regex_env(
                "TEST_PATTERN", "^unused$", must_reject=PATH_UNSAFE_KEY_SAMPLES
            )
            == default
        )

    def test_server_module_keeps_default_for_loose_override(self):
        """The server wires the check into both key patterns at import time."""
        env = {k: v for k, v in os.environ.items() if not k.startswith("JIRA_")}
        env["JIRA_ISSUE_KEY_PATTERN"] = ".+"
        env["JIRA_PROJECT_KEY_PATTERN"] = r"[A-Z]+"
        code = (
            "from mcp_atlassian_with_bitbucket_and_privacy.servers import jira;"
            "print(jira.ISSUE_KEY_PATTERN);print(jira.PROJECT_KEY_PATTERN)"
        )
        out = subprocess.run(  # noqa: S603 - fixed argument list
            [sys.executable, "-c", code],
            env=env,
            capture_output=True,
            text=True,
            check=True,
            timeout=120,
        ).stdout.split()
        assert out == [_DEFAULT_ISSUE, _DEFAULT_PROJECT]
