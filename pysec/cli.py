import click
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from rich.console import Console
from pysec.scanner import Scanner
from pysec.report import display_results, generate_json_report, generate_html_report

console = Console()


def generate_opencode_instructions(results: list) -> str:
    """Generate fix instructions for OpenCode"""
    by_type = {}
    for issue in results:
        t = issue.get("type", "unknown")
        if t not in by_type:
            by_type[t] = []
        by_type[t].append(issue)
    
    instructions = """## Security Fix Instructions

Fix these security vulnerabilities using best practices:

### SQL Injection
**Good:** `cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))`

"""
    
    for issue_type, issues in sorted(by_type.items(), key=lambda x: -len(x[1])):
        instructions += f"### {issue_type} ({len(issues)} issues)\n"
        
        if issue_type == "sql_injection":
            instructions += "**Fix:** Use parameterized queries: `cursor.execute(query, (params,))`\n"
        elif issue_type == "hardcoded_secret":
            instructions += "**Fix:** Use `os.environ.get('SECRET')` or `os.getenv('API_KEY')`\n"
        elif issue_type == "eval_usage":
            instructions += "**Fix:** Use `ast.literal_eval()` or `json.loads()` instead of eval/exec\n"
        elif issue_type == "path_traversal":
            instructions += "**Fix:** Use `Path(base) / filename` with validation\n"
        elif issue_type == "yaml_load":
            instructions += "**Fix:** Use `yaml.safe_load()` instead of `yaml.load()`\n"
        elif issue_type == "command_injection":
            instructions += "**Fix:** Use `subprocess.run([args], shell=False)`\n"
        elif issue_type == "weak_crypto":
            instructions += "**Fix:** Use `hashlib.sha256()` instead of MD5/SHA1\n"
        elif issue_type == "insecure_random":
            instructions += "**Fix:** Use `secrets` module instead of `random`\n"
        elif issue_type == "pickle_insecure":
            instructions += "**Fix:** Use `json.loads()` instead of `pickle.loads()`\n"
        elif issue_type == "debug_enabled":
            instructions += "**Fix:** Use `os.environ.get('DEBUG', 'false') == 'true'`\n"
        elif issue_type == "ssl_verify_disabled":
            instructions += "**Fix:** Use `verify=True` instead of `verify=False`\n"
        elif issue_type == "vulnerable_dependency":
            instructions += "**Fix:** Update to latest secure version: `pip install --upgrade PACKAGE`\n"
        
        # Show locations
        for issue in issues[:3]:
            instructions += f"- {issue.get('location', 'unknown')}\n"
        if len(issues) > 3:
            instructions += f"- ... and {len(issues) - 3} more\n"
        instructions += "\n"
    
    instructions += """
## General Best Practices

1. **SQL Injection:** Always use parameterized queries
2. **Secrets:** Use environment variables, never hardcode
3. **Eval/Exec:** Avoid completely, use safer alternatives
4. **Paths:** Validate and sanitize all file paths
5. **Crypto:** Use SHA-256 or stronger
6. **Random:** Use `secrets` module for security-critical operations
"""
    
    return instructions


def apply_fixes(results, path, dry_run):
    """Fix what can be fixed safely. Returns (files changed, results still to deal with)."""
    from pysec.autofix import FIXABLE_TYPES, plan_fixes
    
    root = Path(path)
    fixes, skipped = plan_fixes(results, root if root.is_dir() else root.parent)
    for file, reason in skipped:
        console.print(f"  Skipped {file}: {reason}", markup=False)
    if not fixes:
        console.print("[bold yellow]No issues have a safe automatic fix[/bold yellow]")
        return False, results
    
    total = sum(len(f.changes) for f in fixes)
    if dry_run:
        console.print(f"[bold yellow]🔍 Dry run - {total} fix(es) would be made:[/bold yellow]")
        for f in fixes:
            console.print(f.diff(), markup=False, highlight=False, soft_wrap=True)
        handled = {f"{f.path}:{line}" for f in fixes for line, _ in f.changes}
        return False, [r for r in results if r["type"] not in FIXABLE_TYPES or r["location"] not in handled]
    
    # The originals are kept, so the fixes can be undone without git.
    backup = Path(tempfile.mkdtemp(prefix="pysec-backup-"))
    for number, f in enumerate(fixes, 1):
        (backup / f"{number}-{f.path.name}").write_bytes(f.original)
        f.path.write_bytes(f.fixed)
        for line, message in f.changes:
            console.print(f"  ✓ {f.path}:{line}: {message}", markup=False, soft_wrap=True)
    console.print(f"[bold green]✓ Made {total} fix(es) in {len(fixes)} file(s)[/bold green]")
    console.print(f"  Original files are in {backup}", markup=False, soft_wrap=True)
    return True, results


def show_advice(results):
    """List what is left for a person to fix, grouped by the advice."""
    from pysec.autofix import create_fix_suggestion
    
    advice = {}
    for issue in results:
        text = issue.get("fix") or create_fix_suggestion(issue)
        advice.setdefault((issue.get("type"), text), []).append(issue.get("location"))
    if advice:
        console.print("[bold yellow]These need a person to decide:[/bold yellow]")
    for (issue_type, text), locations in advice.items():
        console.print(f"  • {issue_type}: {text}", markup=False)
        for location in locations:
            console.print(f"      {location}", markup=False, soft_wrap=True)


@click.group()
@click.version_option(version="0.1.0")
def main():
    """Python Security Scanner - Find vulnerabilities in your code"""
    pass


@main.command()
@click.argument("path", default=".")
@click.option("--output", "-o", type=click.Path(), help="Output report file")
@click.option("--format", "-f", type=click.Choice(["text", "json", "html"]), default="text", help="Report format")
@click.option("--severity", type=click.Choice(["critical", "high", "medium", "low"]), help="Filter by severity")
@click.option("--full", is_flag=True, help="Enable full scan (IaC, license, privacy, multilang)")
@click.option("--fix", is_flag=True, help="Fix issues that have a safe replacement, and give advice on the rest")
@click.option("--dry-run", is_flag=True, help="With --fix, show the changes without making them")
@click.option("--opencode", is_flag=True, help="Send issues to OpenCode for intelligent fixing")
@click.option("--rescan", is_flag=True, help="Rescan after OpenCode fixes")
@click.option("--cve", is_flag=True, help="Check pinned dependencies with pip-audit (contacts PyPI)")
@click.option("--skip-test", is_flag=True, help="Skip test files in scan")
@click.option("--skip-example", is_flag=True, help="Skip example/demo/doc directories")
def scan(path, output, format, severity, full, fix, dry_run, opencode, rescan, cve, skip_test, skip_example):
    """Scan a project for security issues"""
    def run_scan():
        return Scanner(path, full_scan=full, skip_test=skip_test, skip_example=skip_example, check_dependencies=cve).scan()
    
    results = run_scan()
    console.print(f"[bold green]  ✓ Scan finished with {len(results)} result(s)[/bold green]")
    if not cve:
        console.print("  Dependencies were not checked; add --cve to check them")
    
    def select(found):
        if not severity:
            return found
        # A failed check is never hidden.
        return [r for r in found if r["severity"] == severity or r["type"] == "scan_error"]
    
    results = select(results)
    
    if fix or dry_run:
        changed, remaining = apply_fixes(results, path, dry_run)
        if changed:
            console.print("[bold blue]🔍 Rescanning after fixes...[/bold blue]")
            results = remaining = select(run_scan())
        show_advice(remaining)
    
    # OpenCode integration
    if opencode and results:
        console.print(f"[bold blue]📤 Sending {len(results)} issues to OpenCode for intelligent fixing...[/bold blue]")
        
        # Generate fix instructions
        fix_instructions = generate_opencode_instructions(results)
        # A private folder with an unpredictable name. It is kept, because OpenCode reads it.
        work_dir = Path(tempfile.mkdtemp(prefix="pysec-"))
        instructions_path = work_dir / "instructions.md"
        instructions_path.write_text(fix_instructions, encoding="utf-8")
        (work_dir / "security_issues.json").write_text(json.dumps({"issues": results}, indent=2), encoding="utf-8")
        
        issue_count = len(results)
        high_count = len([r for r in results if r.get("severity") in ["high", "critical"]])
        medium_count = len([r for r in results if r.get("severity") == "medium"])
        low_count = len([r for r in results if r.get("severity") == "low"])
        
        issue_types = {}
        for r in results:
            t = r.get("type", "unknown")
            issue_types[t] = issue_types.get(t, 0) + 1
        
        type_summary = ", ".join([f"{v} {k}" for k, v in sorted(issue_types.items(), key=lambda x: -x[1])[:5]])
        
        # No text from the scanned project goes in here, and it stays on one line:
        # on Windows, OpenCode is a .cmd file, whose arguments cmd.exe reads again.
        msg = (
            f"Fix the security issues found by pysec: {issue_count} in total, "
            f"{high_count} critical or high, {medium_count} medium, {low_count} low. "
            f"Top issues: {type_summary}. Read instructions.md and security_issues.json in {work_dir}"
        )
        
        try:
            result = subprocess.run(
                [shutil.which("opencode") or "opencode", "run", msg],
                capture_output=True,
                text=True,
                timeout=180
            )
            if result.returncode == 0:
                console.print(f"[bold green]✓ OpenCode invoked successfully[/bold green]")
                
                if rescan:
                    console.print("[bold blue]⏳ Waiting for OpenCode to apply fixes...[/bold blue]")
                    for i in range(8):
                        time.sleep(5)
                        console.print(f"  ⌛ {40-i*5}s remaining...", end="\r")
                    console.print("\n")
                    
                    console.print("[bold blue]🔍 Rescanning...[/bold blue]")
                    new_results = run_scan()
                    if new_results:
                        console.print(f"[bold yellow]⚠ {len(new_results)} issues remain[/bold yellow]")
                    else:
                        console.print("[bold green]✓ All issues fixed by OpenCode![/bold green]")
            else:
                console.print(f"[bold red]✗ OpenCode error: {result.stderr[:200]}[/bold red]")
        except FileNotFoundError:
            console.print("[bold red]✗ OpenCode is not installed[/bold red]")
        except subprocess.TimeoutExpired:
            console.print("[bold yellow]⚠ OpenCode timeout - may still be processing[/bold yellow]")
        except Exception as e:
            console.print(f"[bold red]✗ Error invoking OpenCode: {e}[/bold red]")
    
    if format == "json":
        generate_json_report(results, output)
    elif format == "html":
        generate_html_report(results, output)
    else:
        display_results(results)
        if output:
            console.print(f"[yellow]Note: Use --format json or html to save to file[/yellow]")


@main.command()
@click.argument("package")
def check(package):
    """Check one package version for known vulnerabilities, e.g. django==4.2"""
    from packaging.requirements import InvalidRequirement, Requirement
    from packaging.utils import canonicalize_name
    from pysec.deps import AuditError, audit_packages, pinned_version
    
    try:
        requirement = Requirement(package)
    except InvalidRequirement:
        raise click.UsageError("Give a package and exact version, for example django==4.2")
    version = pinned_version(requirement)
    if version is None:
        raise click.UsageError(f"Give an exact version, for example {requirement.name}==1.2.3")
    
    console.print(f"[bold blue]Checking {requirement.name} {version}...[/bold blue]")
    try:
        vulnerabilities, skipped = audit_packages([(canonicalize_name(requirement.name), version)])
    except AuditError as e:
        raise click.ClickException(str(e))
    if skipped:
        raise click.ClickException(f"{requirement.name} {version} was not found on PyPI, so it was not checked")
    
    if vulnerabilities:
        console.print(f"[bold red]✗ Found {len(vulnerabilities)} vulnerabilities:[/bold red]")
        for vuln in vulnerabilities:
            console.print(f"  - {vuln['id']}: {vuln['summary']}", markup=False)
            if vuln["fix_versions"]:
                console.print(f"    Fixed in: {', '.join(vuln['fix_versions'])}", markup=False)
    else:
        console.print("[bold green]✓ No known vulnerabilities[/bold green]")


@main.command()
@click.argument("path", default=".")
def cve(path):
    """Check a project's pinned dependencies for known vulnerabilities"""
    from pysec.deps import AuditError, scan_dependencies
    
    console.print(f"[bold blue]🔍 Checking dependencies in {path}...[/bold blue]")
    try:
        results = scan_dependencies(Path(path))
    except AuditError as e:
        raise click.ClickException(str(e))
    
    found = [r for r in results if r["type"] == "vulnerable_dependency"]
    unchecked = [r for r in results if r["type"] == "unchecked_dependency"]
    if found:
        console.print(f"[bold red]⚠ Found {len(found)} known vulnerabilities:[/bold red]")
        for r in found:
            console.print(f"  • {r['description']}", markup=False)
            console.print(f"    {r['fix']} ({r['location']})", markup=False)
    else:
        console.print("[bold green]✓ No known vulnerabilities in the dependencies that were checked[/bold green]")
    if unchecked:
        console.print(f"[bold yellow]⚠ {len(unchecked)} could not be checked:[/bold yellow]")
        for r in unchecked:
            console.print(f"  • {r['location']}: {r['description']}", markup=False)


@main.command()
@click.option("--format", "-f", type=click.Choice(["spdx", "cyclonedx", "json"]), default="json", help="SBOM format")
@click.option("--output", "-o", type=click.Path(), help="Output file")
def sbom(format, output):
    """Generate Software Bill of Materials"""
    console.print(f"[bold blue]📦 Generating SBOM ({format})...[/bold blue]")
    
    try:
        if format == "spdx":
            from pysec.sbom import generate_sbom_spdx
            content = generate_sbom_spdx(output)
        elif format == "cyclonedx":
            from pysec.sbom import generate_sbom_cyclonedx
            content = generate_sbom_cyclonedx(output)
        else:
            from pysec.sbom import generate_sbom_json
            content = generate_sbom_json(output)
        
        if not output:
            console.print(content[:500])
        else:
            console.print(f"[green]SBOM saved to {output}[/green]")
    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")


@main.command()
def sast():
    """Run SAST tools (Bandit, Semgrep, Ruff)"""
    console.print("[bold blue]🔍 Running SAST tools...[/bold blue]")
    
    try:
        from pysec.sast import scan_all_sast
        results = scan_all_sast()
        
        for r in results:
            if "error" in r:
                console.print(f"[yellow]⚠ {r['error']}[/yellow]")
            else:
                sev = r.get("severity", "unknown")
                desc = r.get("description", "")
                loc = r.get("location", "")
                console.print(f"[{sev}]{sev.upper()}[/{sev}] {desc} @ {loc}")
    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")


@main.command()
@click.option("--dockerfile", default="Dockerfile", help="Dockerfile to scan")
def container(dockerfile):
    """Scan Dockerfiles and container images"""
    console.print(f"[bold blue]🐳 Scanning containers...[/bold blue]")
    
    try:
        from pysec.container import scan_container
        results = scan_container(dockerfile=dockerfile)
        
        for r in results:
            if "error" in r:
                console.print(f"[yellow]⚠ {r['error']}[/yellow]")
            else:
                sev = r.get("severity", "unknown")
                desc = r.get("description", "")
                loc = r.get("location", "")
                console.print(f"[{sev}]{sev.upper()}[/{sev}] {desc} @ {loc}")
    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")


@main.command()
def iac():
    """Scan Infrastructure as Code (Terraform, K8s, CloudFormation)"""
    console.print("[bold blue]🏗️ Scanning IaC...[/bold blue]")
    
    try:
        from pysec.iac import scan_iac
        results = scan_iac()
        
        for r in results:
            sev = r.get("severity", "unknown")
            desc = r.get("description", "")
            loc = r.get("location", "")
            console.print(f"[{sev}]{sev.upper()}[/{sev}] {desc} @ {loc}")
    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")


@main.command()
def license():
    """Check dependency licenses"""
    console.print("[bold blue]📜 Checking licenses...[/bold blue]")
    
    try:
        from pysec.license import scan_licenses
        results = scan_licenses()
        
        for r in results:
            sev = r.get("severity", "unknown")
            desc = r.get("description", "")
            loc = r.get("location", "")
            console.print(f"[{sev}]{sev.upper()}[/{sev}] {desc} @ {loc}")
    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")


@main.command()
def privacy():
    """Scan for PII and privacy issues"""
    console.print("[bold blue]🔐 Scanning for privacy issues...[/bold blue]")
    
    try:
        from pysec.privacy import scan_privacy
        results = scan_privacy()
        
        for r in results:
            sev = r.get("severity", "unknown")
            desc = r.get("description", "")
            loc = r.get("location", "")
            console.print(f"[{sev}]{sev.upper()}[/{sev}] {desc} @ {loc}")
    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")


@main.command()
@click.option("--port", default=5000, help="Port to run dashboard")
@click.option("--results-dir", default="scan-results", help="Directory for scan results")
def serve(port, results_dir):
    """Start the pysec dashboard web server"""
    try:
        from pysec.dashboard import app, RESULTS_DIR
        import os
        os.environ["RESULTS_DIR"] = results_dir
        console.print(f"[bold green]Starting dashboard on http://localhost:{port}[/bold green]")
        app.run(host="0.0.0.0", port=port)
    except ImportError:
        console.print("[bold red]Error: Flask not installed. Install with: pip install flask[/bold red]")


if __name__ == "__main__":
    main()