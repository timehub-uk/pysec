"""Advice on how to fix each kind of issue. Nothing here changes files."""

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
