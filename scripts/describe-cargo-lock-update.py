#!/usr/bin/env python3
"""Write a Markdown PR body for a Cargo.lock diff and print its title."""

import argparse
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
import tomllib


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    source: str
    revision: str

    @property
    def compatibility(self) -> tuple[str, ...]:
        """Return the version components that define Cargo's caret range."""
        major, minor, patch = self.version.split(".", 2)
        if major != "0":
            return (major,)
        if minor != "0":
            return (major, minor)
        return (major, minor, patch.split("-", 1)[0].split("+", 1)[0])

    def display_version(self) -> str:
        if self.revision:
            return f"{self.version} ({self.revision[:12]})"
        return self.version


@dataclass(frozen=True)
class Change:
    before: Package | None
    after: Package | None


def load_packages(path: Path) -> set[Package]:
    with path.open("rb") as file:
        lockfile = tomllib.load(file)
    packages = set()
    for package in lockfile["package"]:
        source = package.get("source", "")
        source, _, revision = source.partition("#") if source.startswith("git+") else (source, "", "")
        packages.add(Package(package["name"], package["version"], source, revision))
    return packages


def compare(before: set[Package], after: set[Package]) -> list[Change]:
    removed = defaultdict(list)
    added = defaultdict(list)
    for package in before - after:
        removed[package.name, package.source].append(package)
    for package in after - before:
        added[package.name, package.source].append(package)

    changes = []
    for key in removed.keys() | added.keys():
        old, new = removed[key], added[key]
        # Match Git revision bumps first, then versions within the same
        # compatibility range. Leave ambiguous matches as additions/removals.
        for field in ("version", "compatibility"):
            for package in old.copy():
                value = getattr(package, field)
                matches = [candidate for candidate in new if getattr(candidate, field) == value]
                if len(matches) == 1 and sum(getattr(candidate, field) == value for candidate in old) == 1:
                    replacement = matches[0]
                    changes.append(Change(package, replacement))
                    old.remove(package)
                    new.remove(replacement)
        if len(old) == len(new) == 1:
            changes.append(Change(old.pop(), new.pop()))
        changes.extend(Change(package, None) for package in old)
        changes.extend(Change(None, package) for package in new)
    return changes


def render_body(changes: list[Change]) -> str:
    lines = ["Weekly update of indirect, test, and tooling dependencies.", ""]
    buckets = {"Updated": [], "Added": [], "Removed": []}
    for change in changes:
        old, new = change.before, change.after
        if old and new:
            buckets["Updated"].append(f"- {new.name}: {old.display_version()} -> {new.display_version()}")
        elif new:
            buckets["Added"].append(f"- {new.name}: {new.display_version()}")
        else:
            buckets["Removed"].append(f"- {old.name}: {old.display_version()}")
    for section, entries in buckets.items():
        if entries:
            lines.extend([f"## {section}", "", *sorted(entries), ""])
    if not changes:
        lines.append("Cargo refreshed lockfile metadata without changing package versions or Git revisions.")
    return "\n".join(lines).rstrip() + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("body", type=Path, help="path for the Markdown PR body")
    args = parser.parse_args()

    changes = compare(load_packages(args.before), load_packages(args.after))
    args.body.write_text(render_body(changes), encoding="utf-8")
    count = len(changes)
    if count:
        noun = "dependency" if count == 1 else "dependencies"
        print(f"build: update {count} {noun}")
    else:
        print("build: refresh Cargo.lock")


if __name__ == "__main__":
    main()
