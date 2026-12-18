"""The UI build must not run on a Node.js release affected by CVE-2026-143945.

Node 26.15.0 and earlier carry a critical memory-corruption bug in JSON.parse
(fixed in 26.15.1). ui/Dockerfile tracks node:26-alpine and guards the patch
level with a NODE_MIN check; CI installs the newest 26.x with check-latest.
These tests fail if either safeguard is removed or the floor is lowered.
https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FLOOR = (26, 15, 1)


def _node_stages(dockerfile: str) -> list[str]:
    stages = re.split(r"^(?=FROM )", dockerfile, flags=re.M)
    return [s for s in stages if s.startswith("FROM node:")]


def test_every_node_stage_enforces_the_floor():
    stages = _node_stages((ROOT / "ui" / "Dockerfile").read_text(encoding="utf-8"))
    assert stages, "ui/Dockerfile has no FROM node:... stage"
    for stage in stages:
        name = stage.splitlines()[0]
        m = re.search(r"^ARG NODE_MIN=(\d+)\.(\d+)\.(\d+)$", stage, flags=re.M)
        assert m, f"{name}: missing ARG NODE_MIN=<x.y.z>"
        assert tuple(map(int, m.groups())) >= FLOOR, f"{name}: NODE_MIN below 26.15.1"
        assert re.search(
            r"^RUN node -e .*process\.env\.NODE_MIN.*process\.exit\(1\)", stage, flags=re.M
        ), f"{name}: NODE_MIN check step missing"


def test_ci_installs_latest_node_patch():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    setup_node = len(re.findall(r"uses: actions/setup-node@", ci))
    check_latest = len(re.findall(r"^\s*check-latest:\s*true\s*$", ci, flags=re.M))
    assert setup_node > 0, "no actions/setup-node step in ci.yml"
    assert check_latest >= setup_node, "a setup-node step lacks check-latest: true"
