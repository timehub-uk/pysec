"""--fix must repair flagged code and leave everything else byte for byte the same."""

import ast
import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from pysec.cli import main

ENV = 'os.environ.get("DEBUG", "").lower() == "true"'


def run(*args):
    result = CliRunner().invoke(main, [str(a) for a in args])
    assert result.exit_code == 0, result.output
    return result.output


def fix(tmp_path, source):
    file = tmp_path / "app.py"
    file.write_bytes(source.encode())
    run("scan", tmp_path, "--fix")
    return file.read_bytes().decode()


FIXED = {
    "yaml plain": ("import yaml\nx = yaml.load(f)\n", "import yaml\nx = yaml.safe_load(f)\n"),
    "yaml keyword": ("import yaml\nx = yaml.load(open(a, 'r'), Loader=yaml.FullLoader)  # é\n",
                     "import yaml\nx = yaml.safe_load(open(a, 'r'))  # é\n"),
    "yaml positional": ("import yaml\ny = 'é'; x = yaml.load(f, yaml.Loader)\n",
                        "import yaml\ny = 'é'; x = yaml.safe_load(f)\n"),
    "yaml over lines": ("import yaml\nx = yaml.load(\n    f,\n    Loader=yaml.UnsafeLoader,\n)\n",
                        "import yaml\nx = yaml.safe_load(\n    f,\n)\n"),
    "random token": ("import random\ndef make_token():\n    return random.randint(1, 6)\n",
                     "import random\ndef make_token():\n    return random.SystemRandom().randint(1, 6)\n"),
    "verify": ("import requests\nrequests.get(u,\n    verify=False)\n", "import requests\nrequests.get(u,\n    verify=True)\n"),
    "debug setting": ('"""Doc."""\nfrom __future__ import annotations\n\nDEBUG = True\n',
                      f'"""Doc."""\nfrom __future__ import annotations\n\nimport os\nDEBUG = {ENV}\n'),
    "debug run": ('import os\napp.run(host="x", debug=True)\n', f'import os\napp.run(host="x", debug={ENV})\n'),
    "os imported too late": ("DEBUG = True\nimport os\n", f"import os\nDEBUG = {ENV}\nimport os\n"),
    "windows line ends": ("import yaml\r\nDEBUG = True\r\nyaml.load(f)\r\n",
                          f"import os\r\nimport yaml\r\nDEBUG = {ENV}\r\nyaml.safe_load(f)\r\n"),
    "byte order mark": ("\ufeffimport yaml\nyaml.load(f)", "\ufeffimport yaml\nyaml.safe_load(f)"),
}


@pytest.mark.parametrize("name", FIXED)
def test_fixed(tmp_path, name):
    before, after = FIXED[name]
    assert fix(tmp_path, before) == after
    assert fix(tmp_path, after) == after  # a second run changes nothing


UNCHANGED = {
    "safe loader": "import yaml\nyaml.load(f, Loader=yaml.SafeLoader)\n",
    "custom loader": "import yaml\nyaml.load(f, Loader=MyLoader)\n",
    "other yaml": "from mylib import yaml\nyaml.load(f)\n",
    "in a string": "import yaml\nx = 'yaml.load(f)'  # yaml.load(f)\n",
    "bracketed argument": "import yaml\nyaml.load((f), yaml.Loader)\n",
    "dice roll": "import random\ndef roll():\n    return random.randint(1, 6)\n",
    "seeded": "import random\nrandom.seed(1)\ntoken = random.random()\n",
    "os means something else": "os = 1\nDEBUG = True\n",
    "needs a decision": ('import os, pickle, hashlib\ndef greet(name):\n    return f"Hello {name}"\n'
                         'os.system("echo hi")\npickle.loads(b)\nhashlib.md5(b"x")\neval(x)\n'
                         'cur.execute(f"SELECT {x}")\npassword' + ' = "hunter2hunter2"\nurl = "http://example.com"\n'),
    "not python": "yaml.load(f\n",
}


@pytest.mark.parametrize("name", UNCHANGED)
def test_left_alone(tmp_path, name):
    assert fix(tmp_path, UNCHANGED[name]) == UNCHANGED[name]


def test_dry_run_shows_the_change_and_writes_nothing(tmp_path):
    file = tmp_path / "app.py"
    file.write_text("import yaml\nx = yaml.load(f)\n")
    output = run("scan", tmp_path, "--fix", "--dry-run")
    assert "-x = yaml.load(f)" in output and "+x = yaml.safe_load(f)" in output
    assert "need a person" not in output
    assert file.read_text() == "import yaml\nx = yaml.load(f)\n"


def test_relative_subfolder_backup_severity_and_report(tmp_path, monkeypatch):
    source = "import yaml, random\nyaml.load(f)\ntoken = random.random()\neval(x)\n"
    (tmp_path / "sub").mkdir()
    file = tmp_path / "sub" / "app.py"
    file.write_text(source)
    backup = tmp_path / "backup"
    backup.mkdir()
    monkeypatch.setattr("pysec.cli.tempfile.mkdtemp", lambda **k: str(backup))
    monkeypatch.chdir(tmp_path)
    run("scan", "sub", "--fix", "--severity", "high", "--format", "json", "-o", "out.json")
    assert file.read_text() == source.replace("yaml.load", "yaml.safe_load")
    assert [p.read_text() for p in backup.iterdir()] == [source]
    assert {i["type"] for i in json.loads(Path("out.json").read_text())["issues"]} == {"eval_usage"}


def test_link_outside_the_folder_is_not_changed(tmp_path):
    outside = tmp_path / "outside.py"
    outside.write_text("import yaml\nyaml.load(f)\n")
    project = tmp_path / "project"
    project.mkdir()
    try:
        (project / "app.py").symlink_to(outside)
    except OSError:
        pytest.skip("links are not available")
    assert "outside the scanned folder" in run("scan", project, "--fix")
    assert "safe_load" not in outside.read_text()


def test_fixed_secret_still_behaves_the_same(tmp_path):
    source = "import random\ndef make_token():\n    return [random.choice('ab'), random.randrange(3), random.random()]\n"
    space = {}
    exec(compile(ast.parse(fix(tmp_path, source)), "app", "exec"), space)
    a, b, c = space["make_token"]()
    assert a in "ab" and b in range(3) and 0 <= c < 1
