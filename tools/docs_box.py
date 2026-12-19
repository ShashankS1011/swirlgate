"""The documentation configuration for the copy that ships in the .deb.

The same pages as the website's, without the brand kit (logos in every size, the zip, the preview) and the
README's headline pictures: a box never shows them, and they are about 1.6 MB of its disk. The website keeps the
brand page with its downloads, built by the plain `make docs`.

Derived from zensical.toml, so the navigation and every other setting are written once: the page "Brand and logos"
leaves the navigation, its files leave the build, and the docs' own logo and favicon (brand/swirlgate-mark.svg) stay. The theme override that names a
page's markdown form (custom_dir) is dropped too: only the public site has those files.
`make docs-box` builds with the result.
"""
from __future__ import annotations

import sys
from pathlib import Path

# gitignore-style, relative to docs/. Everything under brand/ except swirlgate-mark.svg (the header logo and the
# favicon); the pictures only the repository's README shows.
EXCLUDES = (
    "brand/README.md",
    "brand/png/",
    "brand/preview.png",
    "brand/swirlgate-brand.zip",
    "brand/swirlgate-horizontal-*.svg",
    "brand/swirlgate-logo-*.svg",
    "brand/swirlgate-wordmark-*.svg",
    "brand/swirlgate-mark-mono.svg",
    "brand/swirlgate-mark-small.svg",
    "images/readme/",
)
NAV_PAGE = '"brand/README.md"'
SITE_DIR = "site-box"


def derive(text: str) -> str:
    """zensical.toml's text as the box's: the brand page out of the navigation and the build, another output
    directory. A line it cannot find is an error, not a silent no-op: the box would ship the brand kit again."""
    lines = text.splitlines(keepends=True)
    out, nav_gone, custom_gone, excluded, site = [], 0, 0, False, False
    for line in lines:
        if NAV_PAGE in line and line.lstrip().startswith("{"):
            nav_gone += 1
            continue
        if line.startswith("custom_dir ="):
            custom_gone += 1
            continue
        if line.strip() == 'site_dir = "site"':
            line, site = f'site_dir = "{SITE_DIR}"\n', True
        out.append(line)
        if line.strip() == "brand/build/":
            out += [f"{p}\n" for p in EXCLUDES]
            excluded = True
    if nav_gone != 1 or custom_gone != 1 or not excluded or not site:
        raise SystemExit("zensical.toml no longer has the lines tools/docs_box.py rewrites (the brand page's nav entry, "
                         "exclude_docs with brand/build/, site_dir = \"site\", custom_dir)")
    return "".join(out)


def main(argv: list[str]) -> int:
    src, dest = Path("zensical.toml"), Path(argv[1] if len(argv) > 1 else "zensical-box.toml")
    dest.write_text(derive(src.read_text()))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
