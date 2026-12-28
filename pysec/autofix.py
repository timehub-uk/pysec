"""Fix the issues that have a safe replacement, and give advice on the rest.

Only the exact piece of code behind a finding is replaced, using its position in
the syntax tree. Anything that needs a decision (SQL, eval, passwords, hashes,
shell commands) is left alone, because a guess could break or change the program.
"""

import ast
import difflib
import re
import tokenize
from dataclasses import dataclass, field
from io import BytesIO
from pathlib import Path
from typing import Dict


FIX_STRATEGIES = {
    "sql_injection": {
        "fix": "Use parameterized queries: cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))"
    },
    "eval_usage": {
        "fix": "Remove eval/exec calls - use safe alternatives like ast.literal_eval"
    },
    "weak_crypto": {
        "fix": "Use hashlib.sha256() for secure hashing"
    },
    "insecure_random": {
        "fix": "Use secrets module for cryptographic randomness"
    },
    "hardcoded_secret": {
        "fix": "Use environment variables: os.environ.get('SECRET')"
    },
    "hardcoded_db": {
        "fix": "Use environment variables for database credentials"
    },
    "yaml_load": {
        "fix": "Use yaml.safe_load()"
    },
    "pickle_insecure": {
        "fix": "Use JSON instead of pickle"
    },
    "command_injection": {
        "fix": "Use subprocess with shell=False"
    },
    "path_traversal": {
        "fix": "Validate and sanitize file paths"
    },
    "xss": {
        "fix": "Use textContent instead of innerHTML"
    },
    "debug_enabled": {
        "fix": "Use environment variable for debug mode"
    },
    "hardcoded_aws": {
        "fix": "Use IAM roles or environment variables"
    },
    "obfuscated_code": {
        "fix": "Avoid obfuscating code"
    },
    "split_string_secret": {
        "fix": "Use environment variables instead of hardcoded split strings"
    },
    "dynamic_import": {
        "fix": "Use static imports instead of __import__()"
    }
}


def create_fix_suggestion(issue: Dict) -> str:
    """Generate a fix suggestion for an issue"""
    issue_type = issue.get("type", "")
    if issue_type in FIX_STRATEGIES:
        return FIX_STRATEGIES[issue_type].get("fix", "No auto-fix available")
    return "Manual review required"


FIXABLE_TYPES = {"yaml_load", "insecure_random", "debug_true", "debug_enabled", "ssl_disabled"}
UNSAFE_LOADERS = {"Loader", "UnsafeLoader", "FullLoader"}
SECRET_WORDS = {
    "token", "tokens", "password", "passwords", "passwd", "passcode", "secret", "secrets", "otp", "nonce",
    "salt", "session", "csrf", "credential", "credentials", "apikey", "key", "keys",
}
ENV_DEBUG = b'os.environ.get("DEBUG", "").lower() == "true"'


@dataclass
class FileFix:
    path: Path
    original: bytes
    fixed: bytes
    changes: list = field(default_factory=list)  # (line number, what changed)

    def diff(self):
        before = self.original.decode("utf-8-sig").splitlines()
        after = self.fixed.decode("utf-8-sig").splitlines()
        return "\n".join(difflib.unified_diff(before, after, str(self.path), str(self.path), lineterm="", n=0))


class _Source:
    """File content addressed by syntax tree positions, which count UTF-8 bytes."""

    def __init__(self, content):
        self.content = content
        self.starts = [0]
        for line in content.splitlines(keepends=True):
            self.starts.append(self.starts[-1] + len(line))

    def span(self, node):
        return (self.starts[node.lineno - 1] + node.col_offset,
                self.starts[node.end_lineno - 1] + node.end_col_offset)

    def text(self, node):
        start, end = self.span(node)
        return self.content[start:end]


def _words(name):
    return {w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", name)}


def _target_names(node):
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return [node.name]
    if isinstance(node, ast.keyword):
        return [node.arg or ""]
    targets = node.targets if isinstance(node, ast.Assign) else [getattr(node, "target", None)]
    return [getattr(t, "id", None) or getattr(t, "attr", None) or "" for t in targets]


def _walk(node, names=()):
    """Yield (node, names it is stored under), such as the function or variable."""
    yield node, names
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Assign, ast.AnnAssign, ast.keyword)):
        names = (*names, *_target_names(node))
    for child in ast.iter_child_nodes(node):
        yield from _walk(child, names)


def _is_module_call(node, module, attributes=None):
    func = node.func
    return (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == module
            and (attributes is None or func.attr in attributes))


def _fix_yaml(source, call):
    """yaml.load(x[, Loader=<unsafe>]) -> yaml.safe_load(x)"""
    if source.text(call.func) != b"yaml.load" or not call.args or isinstance(call.args[0], ast.Starred):
        return []
    extra = call.args[1:] + call.keywords
    edits = [(*source.span(call.func), b"yaml.safe_load")]
    if not extra:
        return edits
    if len(extra) != 1:
        return []
    loader = extra[0]
    if isinstance(loader, ast.keyword):
        if loader.arg != "Loader":
            return []
        loader = loader.value
    if not (isinstance(loader, ast.Attribute) and isinstance(loader.value, ast.Name)
            and loader.value.id == "yaml" and loader.attr in UNSAFE_LOADERS):
        return []
    gap_start, end = source.span(call.args[0])[1], source.span(loader)[1]
    if not re.fullmatch(rb"\s*,\s*(Loader\s*=\s*)?yaml\.\w+", source.content[gap_start:end]):
        return []
    return edits + [(gap_start, end, b"")]


def _binds(tree, module):
    """True when a name means the module everywhere in the file."""
    imported = False
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".")[0]
                if bound != module:
                    continue
                if isinstance(node, ast.ImportFrom) or alias.name.split(".")[0] != module or alias.asname:
                    return None  # the name means something else
                imported = True
        elif isinstance(node, ast.Name) and node.id == module and not isinstance(node.ctx, ast.Load):
            return None
        elif isinstance(node, ast.arg) and node.arg == module:
            return None
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == module:
            return None
    return imported


def _import_os(source, tree, before_line):
    """Return the edit that adds "import os", [] if not needed, or None if not possible."""
    for node in tree.body:
        if (isinstance(node, ast.Import) and node.lineno < before_line
                and any(a.name.split(".")[0] == "os" and not a.asname for a in node.names)):
            return []
    for index, node in enumerate(tree.body):
        docstring = index == 0 and isinstance(node, ast.Expr) and isinstance(getattr(node.value, "value", None), str)
        if docstring or (isinstance(node, ast.ImportFrom) and node.module == "__future__"):
            continue
        line = min([node.lineno, *(d.lineno for d in getattr(node, "decorator_list", []))])
        start = source.starts[line - 1]
        if node.lineno == line and node.col_offset:
            return None  # shares its line with an earlier statement
        newline = b"\r\n" if b"\r\n" in source.content else b"\n"
        return [(start, start, b"import os" + newline)]
    return None


def fix_source(content, issues_by_line):
    """Fix one Python file. issues_by_line maps line number -> issue types found there.

    Returns (new content, [(line, what changed)]).
    """
    tree = ast.parse(content)
    source = _Source(content)
    modules = {name: _binds(tree, name) for name in ("yaml", "random", "requests", "os")}
    seeded = any(isinstance(n, ast.Call) and _is_module_call(n, "random", {"seed", "setstate"}) for n in ast.walk(tree))
    edits, changes, os_lines = [], [], []

    def found(line, *types):
        return issues_by_line.get(line, set()) & set(types)

    def add(line, message, new_edits):
        if new_edits:
            edits.extend(new_edits)
            changes.append((line, message))
        return bool(new_edits)

    def add_debug(value):
        if modules["os"] is None or source.text(value) != b"True":
            return
        if add(value.lineno, "debug mode is now off unless the DEBUG environment variable is true",
               [(*source.span(value), ENV_DEBUG)]):
            os_lines.append(value.lineno)

    for node, names in _walk(tree):
        if isinstance(node, ast.Assign) and found(node.lineno, "debug_true", "debug_enabled"):
            if [getattr(t, "id", None) for t in node.targets] == ["DEBUG"]:
                add_debug(node.value)
        if not isinstance(node, ast.Call):
            continue

        if modules["yaml"] and _is_module_call(node, "yaml", {"load"}) and found(node.lineno, "yaml_load"):
            add(node.lineno, "yaml.load is now yaml.safe_load", _fix_yaml(source, node))

        if (modules["random"] and not seeded and found(node.lineno, "insecure_random")
                and _is_module_call(node, "random", {"random", "choice", "randint", "randrange"})
                and any(_words(n) & SECRET_WORDS for n in names)
                and source.text(node.func) == b"random." + node.func.attr.encode()):
            add(node.lineno, "random value for a secret now comes from the operating system",
                [(*source.span(node.func), b"random.SystemRandom()." + node.func.attr.encode())])

        for keyword in node.keywords:
            line = keyword.value.lineno
            if (keyword.arg == "debug" and isinstance(node.func, ast.Attribute) and node.func.attr == "run"
                    and found(line, "debug_true", "debug_enabled")):
                add_debug(keyword.value)
            elif (keyword.arg == "verify" and modules["requests"] and _is_module_call(node, "requests")
                    and found(line, "ssl_disabled") and source.text(keyword.value) == b"False"):
                add(line, "HTTPS certificates are now checked", [(*source.span(keyword.value), b"True")])

    if os_lines:
        import_edit = _import_os(source, tree, min(os_lines))
        if import_edit is None:
            return content, []
        edits += import_edit

    for start, end, new in sorted(edits, reverse=True):
        content = content[:start] + new + content[end:]
    ast.parse(content)  # never hand back a file that no longer parses
    return content, sorted(changes)


def plan_fixes(results, root):
    """Work out the fixes for scan results, without changing any file.

    Returns (list of FileFix, list of (path, reason) for files that were skipped).
    """
    root = Path(root).resolve()
    by_file = {}
    for issue in results:
        path, _, line = issue.get("location", "").rpartition(":")
        if path.endswith(".py") and line.isdigit():
            by_file.setdefault(Path(path), {}).setdefault(int(line), set()).add(issue.get("type"))

    fixes, skipped = [], []
    for path, issues_by_line in sorted(by_file.items()):
        try:
            resolved = path.resolve()
            if root != resolved and root not in resolved.parents:
                skipped.append((path, "it is a link to a file outside the scanned folder"))
                continue
            original = path.read_bytes()
            encoding, _ = tokenize.detect_encoding(BytesIO(original).readline)
            if encoding not in ("utf-8", "utf-8-sig"):
                skipped.append((path, f"it uses the {encoding} encoding"))
                continue
            bom = original[:3] if encoding == "utf-8-sig" else b""
            fixed, changes = fix_source(original[len(bom):], issues_by_line)
        except (OSError, SyntaxError, ValueError, RecursionError) as e:
            skipped.append((path, f"it could not be read as Python ({type(e).__name__})"))
            continue
        if changes:
            fixes.append(FileFix(path, original, bom + fixed, changes))
    return fixes, skipped
