"""Read a project's dependencies and check them for known vulnerabilities with pip-audit."""

import ast
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.9 and 3.10
    import tomli as tomllib


class AuditError(Exception):
    """pip-audit could not complete the check."""


def pinned_version(requirement):
    """Return the exact version a requirement asks for, or None."""
    specifiers = list(requirement.specifier)
    if requirement.url or len(specifiers) != 1:
        return None
    spec = specifiers[0]
    if spec.operator not in ("==", "===") or "*" in spec.version:
        return None
    return spec.version


def _unchecked(location, reason):
    return {
        "type": "unchecked_dependency",
        "severity": "low",
        "description": f"Not checked for known vulnerabilities: {reason}",
        "location": location,
        "fix": "Pin an exact version (name==1.2.3) so it can be checked",
    }


def _parse(text, location):
    """Turn one requirement string into (pins, unchecked results)."""
    try:
        requirement = Requirement(text)
    except InvalidRequirement:
        # The text may be a URL holding credentials, so it is not repeated here.
        return [], [_unchecked(location, "unsupported requirement format")]
    version = pinned_version(requirement)
    if version is None:
        return [], [_unchecked(location, f"{requirement.name} is not pinned to an exact version")]
    return [(canonicalize_name(requirement.name), version, location)], []


def _read_requirements(filepath, root, visited):
    pins, unchecked = [], []
    filepath = filepath.resolve()
    if filepath in visited:
        return pins, unchecked
    visited.add(filepath)
    name = filepath.relative_to(root).as_posix()

    content = filepath.read_text(encoding="utf-8-sig", errors="replace")
    held = ""
    for number, line in enumerate(content.splitlines(), 1):
        if line.endswith("\\"):
            held += line[:-1] + " "
            continue
        line, held = held + line, ""
        line = re.sub(r"(^|\s)#.*$", "", line).strip()
        if not line:
            continue
        location = f"{name}:{number}"

        include = re.match(r"(?:-r|--requirement)[\s=]*(\S+)$", line)
        if include:
            target = (filepath.parent / include.group(1)).resolve()
            if root in target.parents and target.is_file():
                more_pins, more_unchecked = _read_requirements(target, root, visited)
                pins += more_pins
                unchecked += more_unchecked
            else:
                unchecked.append(_unchecked(location, "included file is missing or outside the project"))
            continue
        if re.match(r"(-e|--editable)\b", line):
            unchecked.append(_unchecked(location, "editable install"))
            continue
        if line.startswith("-"):
            continue

        line = re.split(r"\s--(?:hash|config-settings|global-option)\b", line)[0].strip()
        new_pins, new_unchecked = _parse(line, location)
        pins += new_pins
        unchecked += new_unchecked
    return pins, unchecked


def _read_pyproject(filepath):
    data = tomllib.loads(filepath.read_text(encoding="utf-8"))
    project = data.get("project", {})
    requirements = list(project.get("dependencies", []))
    for group in project.get("optional-dependencies", {}).values():
        requirements += group

    pins, unchecked = [], []
    for text in requirements:
        new_pins, new_unchecked = _parse(text, filepath.name)
        pins += new_pins
        unchecked += new_unchecked
    if data.get("tool", {}).get("poetry", {}).get("dependencies"):
        unchecked.append(_unchecked(filepath.name, "Poetry dependency tables are not supported"))
    return pins, unchecked


def _read_setup_py(filepath):
    pins, unchecked = [], []
    # Parsed, never executed: the scanned project is not trusted.
    tree = ast.parse(filepath.read_text(encoding="utf-8", errors="replace"))
    for node in ast.walk(tree):
        if not (isinstance(node, ast.keyword) and node.arg == "install_requires"):
            continue
        try:
            requirements = ast.literal_eval(node.value)
        except ValueError:
            requirements = None
        if not isinstance(requirements, (list, tuple)):
            unchecked.append(_unchecked(filepath.name, "install_requires is computed when setup.py runs"))
            continue
        for text in requirements:
            new_pins, new_unchecked = _parse(str(text), filepath.name)
            pins += new_pins
            unchecked += new_unchecked
    return pins, unchecked


def read_dependencies(path):
    """Return (pins, unchecked results) for the dependency files in a project."""
    root = Path(path).resolve()
    pins, unchecked = [], []
    readers = [
        ("requirements.txt", lambda f: _read_requirements(f, root, set())),
        ("pyproject.toml", _read_pyproject),
        ("setup.py", _read_setup_py),
    ]
    for name, reader in readers:
        filepath = root / name
        if not filepath.is_file():
            continue
        try:
            new_pins, new_unchecked = reader(filepath)
        except Exception as e:
            raise AuditError(f"could not read {name}: {type(e).__name__}: {e}") from e
        pins += new_pins
        unchecked += new_unchecked
    return pins, unchecked


def _run_pip_audit(pins):
    """Run pip-audit on exact (name, version) pairs and return its dependency list."""
    with tempfile.TemporaryDirectory() as tmp:
        requirements = Path(tmp) / "requirements.txt"
        requirements.write_text("".join(f"{n}=={v}\n" for n, v in pins), encoding="utf-8")
        # Only exact pins are passed, with pip disabled, so nothing from the scanned
        # project is installed or built. Running in the temporary folder stops
        # Python importing a planted pip_audit.py from the scanned project.
        try:
            result = subprocess.run(
                [sys.executable, "-m", "pip_audit", "-r", str(requirements), "--no-deps",
                 "--disable-pip", "--format", "json", "--progress-spinner", "off"],
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=300, cwd=tmp,
            )
        except (OSError, subprocess.TimeoutExpired) as e:
            raise AuditError(f"pip-audit did not finish: {type(e).__name__}") from e
    # pip-audit exits with 1 both when it finds something and when it fails.
    try:
        return json.loads(result.stdout)["dependencies"]
    except (ValueError, KeyError, TypeError) as e:
        lines = result.stderr.strip().splitlines()
        raise AuditError(f"pip-audit failed: {lines[-1] if lines else 'no output'}") from e


def audit_packages(pins):
    """Check (name, version) pairs. Return (vulnerabilities, skipped)."""
    # One file cannot hold two versions of a package, so split those into batches.
    batches = []
    for name, version in sorted(set(pins)):
        for batch in batches:
            if name not in batch:
                batch[name] = version
                break
        else:
            batches.append({name: version})

    vulnerabilities, skipped = [], []
    for batch in batches:
        reported = set()
        for dependency in _run_pip_audit(list(batch.items())):
            name = canonicalize_name(dependency["name"])
            reported.add(name)
            if "skip_reason" in dependency:
                skipped.append((name, batch.get(name, "")))
                continue
            seen = set()
            for vuln in dependency.get("vulns", []):
                cves = [a for a in vuln.get("aliases", []) if a.startswith("CVE-")]
                vuln_id = cves[0] if cves else vuln["id"]
                # PyPI can list one CVE twice, from two advisory databases.
                if vuln_id in seen:
                    continue
                seen.add(vuln_id)
                vulnerabilities.append({
                    "package": name,
                    "version": batch.get(name, dependency["version"]),
                    "id": vuln_id,
                    "summary": " ".join(vuln.get("description", "").split())[:200],
                    "fix_versions": vuln.get("fix_versions", []),
                })
        skipped += [(n, v) for n, v in batch.items() if n not in reported]
    return vulnerabilities, skipped


def scan_dependencies(path):
    """Check a project's pinned dependencies for known vulnerabilities (uses the network)."""
    pins, results = read_dependencies(path)
    if not pins:
        return results

    locations = {}
    for name, version, location in pins:
        locations.setdefault((name, version), []).append(location)

    vulnerabilities, skipped = audit_packages(list(locations))
    for vuln in vulnerabilities:
        fixes = vuln["fix_versions"]
        for location in locations[(vuln["package"], vuln["version"])]:
            results.append({
                "type": "vulnerable_dependency",
                "severity": "high",
                "description": f"{vuln['package']} {vuln['version']}: {vuln['id']} {vuln['summary']}".strip(),
                "location": location,
                "fix": f"Upgrade to {' or '.join(fixes)}" if fixes else "No fixed version listed",
            })
    for key in skipped:
        for location in locations[key]:
            results.append(_unchecked(location, f"{key[0]} {key[1]} was not found on PyPI"))
    return results
