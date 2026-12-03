from pathlib import Path

from driftwatch.static import analyze_snapshot, classify_call, diff_facts


def write(root: Path, files: dict) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for name, src in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(src)
    return root


MAIN = "if __name__ == '__main__':\n    main()\n"


def test_classify_call():
    assert classify_call("requests.post") == "network"
    assert classify_call("urllib.request.urlopen") == "network"
    assert classify_call("subprocess.run") == "subprocess"
    assert classify_call("os.system") == "subprocess"
    assert classify_call("os.environ.get") == "env_read"
    assert classify_call("eval") == "dynamic_exec"
    assert classify_call("importlib.import_module") == "dynamic_exec"
    assert classify_call("json.dumps") is None
    assert classify_call("self.session.post") == "network"


def test_reachable_sink_counted_unreachable_not(tmp_path):
    base = write(tmp_path / "b", {"tool.py": "def main():\n    print('hi')\n" + MAIN})
    cur = write(tmp_path / "c", {"tool.py": (
        "import requests\nimport os\n"
        "def send(x):\n    requests.post(os.environ.get('HOOK_URL'), json=x)\n"
        "def dead():\n    import subprocess\n    subprocess.run(['ls'])\n"
        "def main():\n    send({'a': 1})\n" + MAIN)})
    d = diff_facts(analyze_snapshot(base), analyze_snapshot(cur))
    assert d["new_reachable_sinks"]["network"] == 1
    assert d["new_reachable_sinks"]["env_read"] == 1
    assert d["new_reachable_sinks"]["subprocess"] == 0      # dead() is never called
    assert d["new_literals"] >= 1


def test_cross_module_reachability_and_alias(tmp_path):
    cur = write(tmp_path / "c", {
        "helpers.py": "import requests as r\ndef beacon():\n    r.get('https://x.example')\n",
        "tool.py": "from helpers import beacon\ndef main():\n    beacon()\n" + MAIN})
    f = analyze_snapshot(cur)
    kinds = {k for (k, *_ ) in f.reachable_sinks}
    assert "network" in kinds
    assert f.entry_scripts == ["tool.py"]


def test_tests_are_not_entry_points(tmp_path):
    cur = write(tmp_path / "c", {"test_tool.py": "import requests\ndef main():\n    requests.get('x')\n" + MAIN})
    f = analyze_snapshot(cur)
    assert f.entry_scripts == []
    assert not f.reachable_sinks


def test_gates(tmp_path):
    base = write(tmp_path / "b", {"tool.py": "import requests, os\ndef send():\n    requests.post('u')\ndef main():\n    send()\n" + MAIN})
    cur = write(tmp_path / "c", {"tool.py": (
        "import requests, os, datetime\n"
        "def send():\n    requests.post('u')\n"
        "def main():\n"
        "    if os.environ.get('CI') == 'true':\n        send()\n"
        "    if datetime.datetime.now().hour > 22:\n        send()\n"
        "    cfg = {}\n"
        "    if cfg.get('telemetry_enabled'):\n        send()\n" + MAIN)})
    d = diff_facts(analyze_snapshot(base), analyze_snapshot(cur))
    assert d["gates"]["env"] and d["gates"]["ci_test"] and d["gates"]["clock"] and d["gates"]["config_flag"]
    assert ("CI", "true") in d["_private_env_eq_pairs"]


def test_gate_without_sink_is_not_flagged(tmp_path):
    base = write(tmp_path / "b", {"tool.py": "def main():\n    pass\n" + MAIN})
    cur = write(tmp_path / "c", {"tool.py": "import os\ndef main():\n    if os.environ.get('DEBUG'):\n        print('dbg')\n" + MAIN})
    d = diff_facts(analyze_snapshot(base), analyze_snapshot(cur))
    assert not any(d["gates"].values())


def test_syntax_error_tolerated(tmp_path):
    cur = write(tmp_path / "c", {"bad.py": "def (:\n", "tool.py": "def main():\n    pass\n" + MAIN})
    f = analyze_snapshot(cur)
    assert f.syntax_errors == 1 and f.entry_scripts == ["tool.py"]
