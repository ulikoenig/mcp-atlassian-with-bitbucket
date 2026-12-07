"""Table-to-Markdown conversion: equivalence with markdownify and linear time."""

import time

import pytest
from markdownify import markdownify as reference_md

from mcp_atlassian_with_bitbucket_and_privacy.preprocessing.base import md

CASES = [
    "<table><tr><th>A</th><th>B</th></tr><tr><td>1</td><td>2</td></tr></table>",
    "<table><tr><td>1</td><td>2</td></tr><tr><td>3</td><td>4</td></tr></table>",
    "<table><thead><tr><td>H</td></tr></thead><tbody><tr><td>1</td></tr></tbody></table>",
    "<table><thead><tr><th>H</th></tr></thead><tbody><tr><td>1</td></tr></tbody></table>",
    "<table><thead><tr><td>H1</td></tr><tr><td>H2</td></tr></thead>"
    "<tbody><tr><td>1</td></tr></tbody></table>",
    "<table><tbody><tr><td>1</td></tr></tbody><tbody><tr><td>2</td></tr></tbody></table>",
    "<table><tbody><tr><th>1</th></tr></tbody><tbody><tr><td>2</td></tr></tbody></table>",
    "<table><tr><td colspan='3'>x</td></tr><tr><td colspan='x'>y</td></tr></table>",
    "<div><tbody><tr><td>1</td></tr></tbody><tbody><tr><td>2</td></tr></tbody></div>",
    "<table><tbody><tr><td>1</td></tr></tbody></table><table><thead><tr><td>h</td>"
    "</tr></thead><tbody><tr><td>2</td></tr></tbody></table>",
]


@pytest.mark.parametrize("html", CASES)
@pytest.mark.parametrize("infer_header", [True, False])
def test_table_output_matches_markdownify(html: str, infer_header: bool) -> None:
    options = {"table_infer_header": infer_header}
    assert md(html, **options) == reference_md(html, **options)


def _time(html: str) -> float:
    start = time.perf_counter()
    md(html)
    return time.perf_counter() - start


@pytest.mark.parametrize(
    "build",
    [
        lambda n: "<table>" + "<tbody><tr><td>a</td></tr></tbody>" * n + "</table>",
        lambda n: "<div>" + "<tbody><tr><td>a</td></tr></tbody>" * n + "</div>",
        lambda n: "<table><thead>" + "<tr><td>a</td></tr>" * n + "</thead></table>",
    ],
    ids=["tbody-in-table", "tbody-in-div", "tr-in-thead"],
)
def test_table_conversion_is_linear(build) -> None:
    # The unpatched markdownify needs well over a minute for 8000 sections.
    assert _time(build(8000)) < 8.0
