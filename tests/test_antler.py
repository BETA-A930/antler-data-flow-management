from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from antler import Antler


def test_alias(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    shell = Antler()
    assert shell.expand_alias("ll") == "ls -la"


def test_expand_alias_with_arguments():
    shell = Antler()
    assert shell.expand_alias("cls here") == "clear here"


def test_builtins_include_core_commands():
    shell = Antler()
    assert {"cd", "clear", "echo", "env", "exit", "help", "pwd"} <= shell.builtins
