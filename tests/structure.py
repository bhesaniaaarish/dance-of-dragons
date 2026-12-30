#!/usr/bin/env python3
"""Structural checks for the dance-of-dragons repository.

Fails when the two-way link between a SKILL.md router and its references breaks,
when a version drifts, when a script is not executable, or when placeholder text
survives into the tree.

Usage:
  structure.py            full check
  structure.py --docs     markdown and link checks only
  structure.py --quiet
"""
from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILLS = ["dance-of-dragons-defense", "dance-of-dragons-forge", "dance-of-dragons"]

REQUIRED_ROOT = [
    "README.md", "LICENSE", "CHANGELOG.md", "CONTRIBUTING.md", "SECURITY.md",
    ".gitignore", ".editorconfig", "pyproject.toml",
    ".github/workflows/validate.yml",
    "docs/install-any-agent.md", "docs/architecture.md", "tools/bundle.sh",
]

FORBIDDEN_WORDS = ["omni", "FIXME", "XXX", "TODO"]
FORBIDDEN_RE = re.compile(r"\b(" + "|".join(FORBIDDEN_WORDS) + r")\b", re.I)
SKIP_FILES = {
    "tests/structure.py",
    # the review/hunt scanners match these words on purpose
    "skills/dance-of-dragons/scripts/review/vuln-finder.py",
    "skills/dance-of-dragons/hunt/scripts/rules_managed.py",
    "skills/dance-of-dragons/hunt/scripts/rules_table.py",
    "skills/dance-of-dragons/hunt/assets/families.json",
    "skills/dance-of-dragons/hunt/references/dracarys-forensics.md",
    "skills/dance-of-dragons/hunt/references/coverage-universe.md",
    "skills/dance-of-dragons/hunt/references/prediction-engine.md",
    "skills/dance-of-dragons/hunt/assets/finding-note.yaml",
    "skills/dance-of-dragons/hunt/scripts/selftest.py",
    "skills/dance-of-dragons/hunt/scripts/predict.py",
    "skills/dance-of-dragons/hunt/assets/coverage.csv",
    "skills/dance-of-dragons/hunt/references/taxonomy.md",
    "skills/dance-of-dragons/hunt/references/invariants.md",
    "skills/dance-of-dragons/references/review-06-weakness-taxonomy.md",
    "skills/dance-of-dragons/references/review-07-expert-panel.md",
    "skills/dance-of-dragons/references/review-08-invariant-hunting.md",
}
SKIP_DIRS = {".git", "__pycache__", ".ruff_cache", "node_modules", "dist", "single-skill"}

errors = []
warnings = []
checked = 0


def fail(message: str) -> None:
    errors.append(message)


def warn(message: str) -> None:
    warnings.append(message)


def read(path: str) -> str:
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read()


def walk():
    for base, dirs, names in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in names:
            yield os.path.join(base, name)


def parse_frontmatter(path: str) -> dict:
    """Parse YAML frontmatter strictly.

    A plain scalar containing ": " is invalid YAML, and every skill uploader
    parses frontmatter with a real YAML parser, so a description written that way
    makes the whole package "not a valid skill".
    """
    text = read(path)
    if not text.startswith("---"):
        fail(f"{rel(path)}: no frontmatter")
        return {}
    end = text.find("\n---", 3)
    if end < 0:
        fail(f"{rel(path)}: unterminated frontmatter")
        return {}
    block = text[3:end]
    try:
        import yaml
    except ImportError:
        yaml = None
    if yaml is not None:
        try:
            data = yaml.safe_load(block)
        except Exception as exc:  # noqa: BLE001 - any YAML error is a failure
            fail(f"{rel(path)}: frontmatter is not valid YAML: {str(exc).splitlines()[0]}")
            return {}
        if not isinstance(data, dict):
            fail(f"{rel(path)}: frontmatter is not a mapping")
            return {}
        return {str(k): str(v) for k, v in data.items()}
    for line in block.splitlines():
        if not line.strip() or line.startswith((" ", "\t")):
            continue
        key, _, value = line.partition(":")
        value = value.strip()
        if ": " in value and not value.startswith(("'", '"')):
            fail(f"{rel(path)}: unquoted '{key.strip()}' contains ': ', quote it")
    data = {}
    key = None
    for line in block.splitlines():
        if not line.strip():
            continue
        if line.startswith((" ", "\t")) and key:
            data[key] = (str(data.get(key, "")) + " " + line.strip()).strip()
            continue
        if ":" in line:
            key, _, value = line.partition(":")
            key = key.strip()
            data[key] = value.strip()
    return data


def rel(path: str) -> str:
    return os.path.relpath(path, ROOT)


def check_root() -> None:
    global checked
    for name in REQUIRED_ROOT:
        checked += 1
        if not os.path.exists(os.path.join(ROOT, name)):
            fail(f"missing required file: {name}")


def check_skill(name: str) -> None:
    global checked
    skill_dir = os.path.join(ROOT, "skills", name)
    skill_md = os.path.join(skill_dir, "SKILL.md")
    if not os.path.isfile(skill_md):
        fail(f"missing {rel(skill_md)}")
        return
    checked += 1
    meta = parse_frontmatter(skill_md)
    for key in ("name", "description", "license", "version"):
        if not meta.get(key):
            fail(f"{rel(skill_md)}: frontmatter missing '{key}'")
    if meta.get("name") and meta["name"] != name:
        fail(f"{rel(skill_md)}: name '{meta['name']}' does not match directory '{name}'")
    description = meta.get("description", "")
    if len(description) < 120:
        warn(f"{rel(skill_md)}: description is short ({len(description)} chars)")

    text = read(skill_md)
    body = text

    refs_dir = os.path.join(skill_dir, "references")
    if not os.path.isdir(refs_dir):
        fail(f"{name}: no references directory")
    else:
        for ref in sorted(os.listdir(refs_dir)):
            if not ref.endswith(".md"):
                continue
            checked += 1
            if ref not in body:
                fail(f"{name}: reference {ref} is not routed from SKILL.md")
            ref_text = read(os.path.join(refs_dir, ref))
            if not ref_text.lstrip().startswith("# "):
                fail(f"{name}: reference {ref} does not start with an H1")
            if len(ref_text.splitlines()) < 20:
                warn(f"{name}: reference {ref} is very short")

    for match in re.finditer(r"`(references/[^`]+\.md)`", body):
        checked += 1
        if not os.path.isfile(os.path.join(skill_dir, match.group(1))):
            fail(f"{name}: SKILL.md routes to missing {match.group(1)}")

    for match in re.finditer(r"`(scripts/[^`\s]+)`", body):
        target = match.group(1).rstrip(".,")
        checked += 1
        if not os.path.exists(os.path.join(skill_dir, target)):
            fail(f"{name}: SKILL.md names missing {target}")

    for match in re.finditer(r"`(assets/[^`\s]+)`", body):
        target = match.group(1).rstrip(".,")
        if "<" in target or "*" in target:
            # a placeholder (assets/.../<slug>/... or .../*.rc), not a file path
            continue
        checked += 1
        if not os.path.exists(os.path.join(skill_dir, target)):
            fail(f"{name}: SKILL.md names missing {target}")

    scripts_dir = os.path.join(skill_dir, "scripts")
    if os.path.isdir(scripts_dir):
        for script in sorted(os.listdir(scripts_dir)):
            path = os.path.join(scripts_dir, script)
            if not os.path.isfile(path):
                continue
            checked += 1
            if not os.access(path, os.X_OK):
                fail(f"{rel(path)}: not executable")
            head = read(path).splitlines()[:1]
            if not head or not head[0].startswith("#!"):
                fail(f"{rel(path)}: missing shebang")


def check_combined() -> None:
    """The combined single-skill manifest, which pack.sh turns into a zip."""
    global checked
    path = os.path.join(ROOT, "tools", "single-skill", "SKILL.md")
    if not os.path.isfile(path):
        fail("missing tools/single-skill/SKILL.md")
        return
    checked += 1
    meta = parse_frontmatter(path)
    if not meta:
        return
    for key in ("name", "description", "license", "version"):
        if not meta.get(key):
            fail(f"{rel(path)}: frontmatter missing '{key}'")
    if meta.get("name") != "dance-of-dragons":
        fail(f"{rel(path)}: name must be 'dance-of-dragons'")
    if len(meta.get("description", "")) < 120:
        warn(f"{rel(path)}: description is short")
    text = read(path)
    for half in ("defense", "forge"):
        checked += 1
        if f"references/{half}-" not in text:
            fail(f"{rel(path)}: no {half} references are routed")
        if f"scripts/{half}/" not in text:
            fail(f"{rel(path)}: no {half} scripts are routed")


def check_versions() -> None:
    global checked
    changelog = read(os.path.join(ROOT, "CHANGELOG.md"))
    pyproject = read(os.path.join(ROOT, "pyproject.toml"))
    match = re.search(r'version\s*=\s*"([^"]+)"', pyproject)
    project_version = match.group(1) if match else ""
    if project_version and project_version not in changelog:
        fail(f"pyproject version {project_version} has no CHANGELOG entry")
    for name in SKILLS:
        path = os.path.join(ROOT, "skills", name, "SKILL.md")
        if not os.path.isfile(path):
            continue
        checked += 1
        version = parse_frontmatter(path).get("version", "")
        if version and version not in changelog:
            fail(f"{name}: version {version} has no CHANGELOG entry")


def check_forbidden() -> None:
    global checked
    for path in walk():
                # Binaries and archives are not text: scanning a zip for words finds noise, not
        # placeholders. Keep this list in step with what the repo actually ships.
        if os.path.splitext(path)[1].lower() in (
                ".pyc", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg",
                ".pdf", ".gz", ".tgz", ".zip", ".whl", ".jar", ".mp4"):
            continue
        try:
            text = read(path)
        except OSError:
            continue
        if rel(path) in SKIP_FILES:
            continue
        for line_no, line in enumerate(text.splitlines(), 1):
            match = FORBIDDEN_RE.search(line)
            if match:
                checked += 1
                fail(f"{rel(path)}:{line_no}: contains '{match.group(0)}'")


def check_json() -> None:
    global checked
    for path in walk():
        if not path.endswith(".json"):
            continue
        checked += 1
        try:
            json.loads(read(path))
        except ValueError as exc:
            fail(f"{rel(path)}: invalid JSON: {exc}")


def check_docs() -> None:
    global checked
    for path in walk():
        if not path.endswith(".md"):
            continue
        checked += 1
        text = read(path)
        prose = re.sub(r"```.*?```", "", text, flags=re.S)
        if prose.count("\n# ") > 1:
            warn(f"{rel(path)}: more than one H1 outside code fences")
        for match in re.finditer(r"\]\(([^)#][^)]*)\)", text):
            link = match.group(1)
            if link.startswith(("http://", "https://", "mailto:")):
                continue
            target = os.path.normpath(os.path.join(os.path.dirname(path), link.split("#")[0]))
            if not os.path.exists(target):
                fail(f"{rel(path)}: broken relative link -> {link}")


def check_install_groups() -> None:
    global checked
    skill = os.path.join(ROOT, "skills", "dance-of-dragons-defense")
    groups_dir = os.path.join(skill, "scripts", "install", "groups")
    tooling = os.path.join(skill, "references", "10-tooling.md")
    if not (os.path.isdir(groups_dir) and os.path.isfile(tooling)):
        return
    text = read(tooling)
    for name in sorted(os.listdir(groups_dir)):
        if not name.endswith(".txt"):
            continue
        group = name[:-4]
        checked += 1
        if f"`{group}`" not in text:
            fail(f"install group '{group}' is not documented in 10-tooling.md")


def main(argv) -> int:
    docs_only = "--docs" in argv
    quiet = "--quiet" in argv

    if docs_only:
        check_docs()
    else:
        check_root()
        for name in SKILLS:
            check_skill(name)
        check_combined()
        check_versions()
        check_forbidden()
        check_json()
        check_install_groups()
        check_docs()

    for message in warnings:
        print(f"warn: {message}")
    for message in errors:
        print(f"error: {message}")
    if not quiet:
        print(f"\n{checked} checks, {len(errors)} error(s), {len(warnings)} warning(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
