from __future__ import annotations

import subprocess


def test_usb_launcher_syntax():
    """This repository test checks that the launcher file is present and executable by Python."""
    completed = subprocess.run(
        ["python3", "-m", "py_compile", "portable/antler_usb_launch.py"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr
