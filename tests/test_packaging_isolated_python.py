"""What the package runs as root through a shell (the maintainer scripts, the apt hook, the helper scripts the unit
and the add-on installs call) starts Python in isolated mode: with `python3 -m` alone the current directory is on the
import path, and `apt` run by root from a directory somebody else can write would import that directory's modules.
Units and udev rules start in `/`, which nobody else writes, and are not held to it."""
import re
from pathlib import Path

PACKAGING = Path(__file__).resolve().parent.parent / "packaging"
SCRIPTS = [PACKAGING / "debian" / n for n in ("postinst", "preinst", "prerm", "postrm")] + \
    [PACKAGING / "apt" / "53swirlgate-addon-services"] + sorted((PACKAGING / "lib").iterdir())


def test_every_python_module_started_from_a_script_is_isolated():
    bad = []
    for path in SCRIPTS:
        for no, line in enumerate(path.read_text().splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            if re.search(r"python3 -m (?!-)", line) and "python3 -I -m" not in line:
                bad.append(f"{path.name}:{no}: {line.strip()[:100]}")
    assert bad == []
