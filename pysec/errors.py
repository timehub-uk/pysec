"""Make scanner failures visible, so a broken scan never looks like a clean one."""


def scan_error(scanner, location, exc, severity="medium"):
    """Build a result that says part of the scan did not run."""
    return {
        "type": "scan_error",
        "severity": severity,
        "description": f"{scanner} scan incomplete: {type(exc).__name__}: {exc}",
        "location": str(location),
        "fix": "Fix the error and scan again; this file or check was not fully covered",
    }
