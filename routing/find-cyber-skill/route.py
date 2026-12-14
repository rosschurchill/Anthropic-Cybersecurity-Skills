"""Return verified candidate paths for one defensive step. Never execute a skill."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
WORK = HERE / "workspace"
STOP = set("a an the to with in for and of on using from implementing configuring deploying building securing security".split())


def tokens(text):
    return set(re.findall(r"[a-z0-9]+", text.lower())) - STOP


def candidates(area, task):
    if area not in {d.name for d in WORK.iterdir() if d.is_dir()}:
        raise ValueError("Unknown domain. See workspace/AGENTS.md.")
    context = (WORK / area / "CONTEXT.md").read_text()
    terms = tokens(task)
    hits = []
    for label, name in re.findall(r"^- (.*?)→ `([a-z0-9-]+)`$", context, re.M):
        words = tokens(label + " " + name)
        common = words & terms
        if not common or len(common) * 2 <= len(terms):
            continue
        hits.append((-len(common), len(words), name))
    hits.sort()
    return [name for score, _, name in hits[:3] if score == hits[0][0]]


def verified_paths(area, names, root, index):
    if not root.is_absolute():
        raise ValueError("Set an absolute CYBER_SKILLS_ROOT.")
    root = root.resolve(strict=True)
    skills_tree = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD:skills"],
                                   text=True, timeout=5).strip()
    if skills_tree != index["skills_tree"]:
        raise ValueError("Library skills tree mismatch.")
    entries = {s["name"]: s for s in index["skills"]}
    paths = []
    for entry in index["skills"]:
        name = entry["name"]
        if not re.fullmatch("[a-z0-9-]+", name) or entry["path"] != f"skills/{name}/SKILL.md":
            raise ValueError("Unexpected index path.")
        path = root / entry["path"]
        if path.resolve(strict=True) != path or hashlib.sha256(path.read_bytes()).hexdigest() != entry["sha256"]:
            raise ValueError("Library file mismatch.")
    for name in names:
        if name not in entries or entries[name]["subdomain"] != area:
            raise ValueError("Route does not match index.")
        paths.append(root / entries[name]["path"])
    return paths


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("area")
    parser.add_argument("keywords", nargs="+")
    args = parser.parse_args()
    names = candidates(args.area, " ".join(args.keywords))
    if not names:
        print("No close match.")
        return
    index = json.loads((HERE / "references/cyber-skills-index.json").read_text())
    root = Path(os.environ.get("CYBER_SKILLS_ROOT", HERE.parent.parent))
    held = json.loads((HERE / "references/held.json").read_text())
    if index["commit"] != held["commit"]:
        raise ValueError("Review domain coverage for the new index.")
    excluded = set(held["held_sha256"])
    if any(s["name"] in names and s["sha256"] in excluded for s in index["skills"]):
        raise ValueError("Candidate outside defensive routing scope.")
    for path in verified_paths(args.area, names, root, index):
        print(path)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(str(exc))
