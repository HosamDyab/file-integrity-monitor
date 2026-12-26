import json

import pytest

from file_integrity.baseline import compare, snapshot
from file_integrity.cli import main

KEY = "test-key-0123456789"


@pytest.fixture
def tree(tmp_path, monkeypatch):
    monkeypatch.setenv("FIM_KEY", KEY)
    root = tmp_path / "etc"
    (root / "sub").mkdir(parents=True)
    (root / "passwd").write_text("root:x:0:0\n")
    (root / "sub" / "app.conf").write_text("debug=false\n")
    (root / "app.log").write_text("start\n")
    baseline = tmp_path / "baseline.json"
    assert main(["init", str(root), "--baseline", str(baseline), "--exclude", "*.log"]) == 0
    return root, baseline


def check(baseline, capsys):
    capsys.readouterr()
    code = main(["check", "--baseline", str(baseline), "--json"])
    out = capsys.readouterr().out
    return code, {(c["kind"], c["path"]) for c in json.loads(out)} if out else set()


def test_unchanged(tree, capsys):
    assert check(tree[1], capsys) == (0, set())


def test_added_removed_modified(tree, capsys):
    root, baseline = tree
    (root / "passwd").write_text("root:x:0:0\nevil:x:0:0\n")
    (root / "sub" / "app.conf").unlink()
    (root / "backdoor").write_text("x")
    assert check(baseline, capsys) == (1, {
        ("modified", "passwd"), ("removed", "sub/app.conf"), ("added", "backdoor")})


def test_same_size_and_timestamp_do_not_hide_a_change(tree, capsys):
    import os
    root, baseline = tree
    before = (root / "passwd").stat()
    (root / "passwd").write_text("toor:x:0:0\n")
    os.utime(root / "passwd", ns=(before.st_atime_ns, before.st_mtime_ns))
    assert check(baseline, capsys)[1] == {("modified", "passwd")}


def test_move_and_permissions(tree, capsys):
    root, baseline = tree
    (root / "sub" / "app.conf").rename(root / "app.conf")
    (root / "passwd").chmod(0o777)
    assert check(baseline, capsys)[1] == {("moved", "app.conf"), ("metadata", "passwd")}


def test_excluded_files_are_ignored(tree, capsys):
    (tree[0] / "app.log").write_text("more\n")
    assert check(tree[1], capsys)[0] == 0


def test_replacing_a_file_with_a_link_is_a_change(tree, capsys):
    root, baseline = tree
    (root / "passwd").unlink()
    (root / "passwd").symlink_to("/tmp/other")
    assert ("modified", "passwd") in check(baseline, capsys)[1]


def test_tampered_baseline(tree, capsys):
    root, baseline = tree
    data = json.loads(baseline.read_text())
    del data["body"]["entries"]["passwd"]
    baseline.write_text(json.dumps(data))
    assert main(["check", "--baseline", str(baseline)]) == 3


def test_wrong_or_missing_key(tree, monkeypatch):
    monkeypatch.setenv("FIM_KEY", "another-key-0123456789")
    assert main(["check", "--baseline", str(tree[1])]) == 3
    monkeypatch.delenv("FIM_KEY")
    assert main(["check", "--baseline", str(tree[1])]) == 2


def test_baseline_inside_the_tree_is_rejected(tree):
    root, _ = tree
    assert main(["init", str(root), "--baseline", str(root / "b.json")]) == 2


def test_compare_ignores_order(tree):
    entries, _ = snapshot(tree[0])
    assert compare(entries, dict(reversed(entries.items()))) == []
