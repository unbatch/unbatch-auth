#!/usr/bin/env python3
"""Release metadata validator and release-notes generator for unbatch-auth.

Uses only the Python 3.11+ standard library (`tomllib`, `json`, `re`, `argparse`).
- Validates that a release tag (`vX.Y.Z`) has a valid SemVer version and matches:
  * root `Cargo.toml` (`[workspace.package].version`)
  * `crates/unbatch-kalkan-worker/Cargo.toml` (`[dependencies].unbatch-auth` version pin)
  * `clients/kz-eds-ts/package.json` (`version`)
  * `CHANGELOG.md` (`## [X.Y.Z]` heading when `--verify` is set)
- Extracts the matching release section from `CHANGELOG.md` and combines it with `SHA256SUMS`.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Final

WORKSPACE_CARGO_TOML: Final[Path] = Path("Cargo.toml")
WORKER_CARGO_TOML: Final[Path] = Path("crates/unbatch-kalkan-worker/Cargo.toml")
TS_PACKAGE_JSON: Final[Path] = Path("clients/kz-eds-ts/package.json")
CHANGELOG_MD: Final[Path] = Path("CHANGELOG.md")
SEMVER_RE: Final[re.Pattern[str]] = re.compile(
    r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)


def read_toml(path: Path) -> dict[str, object]:
    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise RuntimeError(f"unexpected TOML root in {path}")
    return raw


def read_workspace_package_version(path: Path) -> str | None:
    data = read_toml(path)
    workspace = data.get("workspace")
    if isinstance(workspace, dict):
        pkg = workspace.get("package")
        if isinstance(pkg, dict):
            ver = pkg.get("version")
            if isinstance(ver, str):
                return ver
    return None


def read_dependency_version(path: Path, dep: str) -> str | None:
    data = read_toml(path)
    deps = data.get("dependencies")
    if not isinstance(deps, dict):
        return None
    spec = deps.get(dep)
    if isinstance(spec, str):
        return spec
    if isinstance(spec, dict):
        ver = spec.get("version")
        if isinstance(ver, str):
            return ver
    return None


def read_package_json_version(path: Path) -> str | None:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        ver = data.get("version")
        if isinstance(ver, str):
            return ver
    return None


def verify_tag_versions(tag: str, repo_root: Path = Path(".")) -> str:
    tag = tag.strip()
    if not tag.startswith("v") or len(tag) < 2:
        raise RuntimeError(f"expected tag starting with 'v', got: {tag!r}")
    version = tag[1:]
    if not SEMVER_RE.match(version):
        raise RuntimeError(f"tag {tag!r} does not contain a valid SemVer version")

    workspace_toml = repo_root / WORKSPACE_CARGO_TOML
    worker_toml = repo_root / WORKER_CARGO_TOML
    ts_pkg = repo_root / TS_PACKAGE_JSON

    checks: list[tuple[str, str | None]] = [
        (
            "Cargo.toml [workspace.package].version",
            read_workspace_package_version(workspace_toml),
        ),
        (
            "crates/unbatch-kalkan-worker/Cargo.toml [dependencies].unbatch-auth",
            read_dependency_version(worker_toml, "unbatch-auth"),
        ),
        (
            "clients/kz-eds-ts/package.json version",
            read_package_json_version(ts_pkg),
        ),
    ]

    mismatches: list[str] = []
    for label, found in checks:
        if found != version:
            mismatches.append(f"  - {label}: found {found!r}, expected {version!r}")
    if mismatches:
        raise RuntimeError(
            f"tag {tag!r} does not match repository manifests:\n" + "\n".join(mismatches)
        )
    return version


def extract_changelog_section(changelog_path: Path, version: str) -> str:
    if not changelog_path.is_file():
        return ""
    lines = changelog_path.read_text(encoding="utf-8").splitlines()
    header_re = re.compile(rf"^##\s+\[?v?{re.escape(version)}\]?(?:\s|\(|$)")
    capturing = False
    captured: list[str] = []
    for line in lines:
        if capturing:
            if line.startswith("## "):
                break
            captured.append(line)
        elif header_re.match(line):
            capturing = True
    return "\n".join(captured).strip()


def build_release_notes(
    tag: str, version: str, sums_path: Path | None, changelog_path: Path
) -> str:
    body = extract_changelog_section(changelog_path, version)
    if not body:
        body = f"Release `{tag}` of `unbatch-auth`."
    parts = [body]
    if sums_path is not None:
        if not sums_path.is_file():
            raise RuntimeError(f"checksum file not found: {sums_path}")
        sums = sums_path.read_text(encoding="utf-8").strip()
        if not sums:
            raise RuntimeError(f"checksum file is empty: {sums_path}")
        parts.append(f"### SHA256 Checksums\n\n```text\n{sums}\n```")
    return "\n\n".join(parts) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate unbatch-auth release tag metadata and generate release notes."
    )
    parser.add_argument("--tag", required=True, help="Release tag (e.g. v0.2.0)")
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify Cargo.toml, unbatch-kalkan-worker pin, package.json, and CHANGELOG.md match --tag",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path("."),
        help="Path to the repository root (defaults to current working directory)",
    )
    parser.add_argument(
        "--sums", type=Path, default=None, help="Path to combined SHA256SUMS file"
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Write generated Markdown release notes to this path",
    )
    args = parser.parse_args()
    tag: str = str(args.tag)
    verify: bool = bool(args.verify)
    repo_root: Path = args.repo_root
    sums_path: Path | None = args.sums
    out_path: Path | None = args.out

    version = verify_tag_versions(tag, repo_root=repo_root)
    changelog_path = repo_root / CHANGELOG_MD
    changelog_body = extract_changelog_section(changelog_path, version)
    if verify and not changelog_body:
        raise RuntimeError(f"no section for [{version}] found in {changelog_path}")

    notes = build_release_notes(tag, version, sums_path, changelog_path)
    if out_path is not None:
        out_path.write_text(notes, encoding="utf-8")
        print(f"Wrote release notes for {tag} -> {out_path}", flush=True)
    else:
        print(
            f"OK: tag={tag} matches all manifests (CHANGELOG section: {len(changelog_body)} chars)",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
