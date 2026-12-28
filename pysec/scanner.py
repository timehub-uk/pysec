import os
import re
from pathlib import Path
from pysec.deps import scan_dependencies
from pysec.code import scan_code_vulnerabilities
from pysec.secrets import scan_secrets
from pysec.config import scan_config_files
from pysec.errors import scan_error
from pysec.iac import scan_iac
from pysec.license import scan_licenses
from pysec.multilang import scan_multilang
from pysec.privacy import scan_privacy


def load_ignore_patterns(path):
    """Load ignore patterns from .pysecignore file"""
    ignore_file = Path(path) / ".pysecignore"
    patterns = []
    
    if ignore_file.exists():
        for line in ignore_file.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                patterns.append(line)
    
    return patterns


def should_ignore(filepath, patterns):
    """Check if filepath matches any ignore pattern"""
    filepath_str = str(filepath)
    
    for pattern in patterns:
        if pattern in filepath_str:
            return True
        if pattern.endswith("/") and pattern.rstrip("/") in filepath_str:
            return True
        if "*" in pattern:
            import fnmatch
            if fnmatch.fnmatch(filepath_str, pattern):
                return True
    
    return False


class Scanner:
    def __init__(self, path=".", full_scan=False, skip_test=False, skip_example=False, ignore_file=None, check_dependencies=False):
        self.path = Path(path)
        self.full_scan = full_scan
        self.skip_test = skip_test
        self.skip_example = skip_example
        self.ignore_patterns = load_ignore_patterns(path) if ignore_file is None else ignore_file
        self.check_dependencies = check_dependencies
    
    def scan(self):
        options = {"skip_example": self.skip_example, "ignore_patterns": self.ignore_patterns}
        scans = [
            ("Python", lambda: scan_code_vulnerabilities(self.path, skip_test=self.skip_test, **options)),
            ("Secret", lambda: scan_secrets(self.path, skip_test=self.skip_test, **options)),
            ("Configuration", lambda: scan_config_files(self.path, **options)),
            ("Language", lambda: scan_multilang(self.path)),
        ]
        
        if self.check_dependencies:
            # Off by default: it sends package names and versions to PyPI.
            scans.append(("Dependency", lambda: scan_dependencies(self.path)))
        
        if self.full_scan:
            scans += [
                ("Infrastructure", lambda: scan_iac(self.path)),
                ("Licence", lambda: scan_licenses(self.path)),
                ("Privacy", lambda: scan_privacy(self.path)),
            ]
        
        results = []
        for name, run in scans:
            try:
                results.extend(run())
            except Exception as e:
                # One broken scanner must not stop the others, or look like a clean result.
                results.append(scan_error(name, self.path, e, severity="high"))
        return results
