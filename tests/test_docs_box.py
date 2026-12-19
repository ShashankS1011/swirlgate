"""The documentation that ships in the .deb has no brand kit and no README pictures; the website's copy keeps them.
The rules live in tools/docs_box.py; these tests pin them to the files in docs/ and to the scripts that build."""
import fnmatch
import importlib.util
import re
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
spec = importlib.util.spec_from_file_location("docs_box", ROOT / "tools" / "docs_box.py")
docs_box = importlib.util.module_from_spec(spec)
spec.loader.exec_module(docs_box)

KEPT = {"brand/swirlgate-mark.svg"}                  # the docs' own logo and favicon


def excluded(rel: str, patterns) -> bool:
    for p in patterns:
        if p.endswith("/") and rel.startswith(p):
            return True
        if not p.endswith("/") and fnmatch.fnmatch(rel, p):
            return True
    return False


def box_config() -> dict:
    return tomllib.loads(docs_box.derive((ROOT / "zensical.toml").read_text()))


def nav_pages(nav) -> list[str]:
    out = []
    for item in nav:
        for _title, target in item.items():
            out += nav_pages(target) if isinstance(target, list) else [target]
    return out


def test_every_brand_file_but_the_docs_own_logo_is_left_out_of_the_box():
    left = [p.relative_to(DOCS).as_posix() for p in (DOCS / "brand").rglob("*") if p.is_file()]
    box = box_config()
    patterns = box["project"]["exclude_docs"].split()
    for rel in left:
        assert excluded(rel, patterns) == (rel not in KEPT), rel


def test_the_readme_pictures_are_left_out_and_the_console_pictures_are_not():
    patterns = box_config()["project"]["exclude_docs"].split()
    pics = [p.relative_to(DOCS).as_posix() for p in (DOCS / "images" / "readme").glob("*")]
    assert pics and all(excluded(p, patterns) for p in pics)
    assert not any(excluded(p.relative_to(DOCS).as_posix(), patterns) for p in (DOCS / "images" / "console").glob("*"))


def test_the_logo_and_favicon_the_theme_needs_are_kept():
    project = box_config()["project"]
    for key in ("logo", "favicon"):
        assert project["theme"][key] == "brand/swirlgate-mark.svg"
    assert not excluded("brand/swirlgate-mark.svg", project["exclude_docs"].split())


def test_the_brand_page_is_not_in_the_boxes_navigation_but_is_in_the_websites():
    site = tomllib.loads((ROOT / "zensical.toml").read_text())["project"]
    assert "brand/README.md" in nav_pages(site["nav"])
    assert "brand/README.md" not in nav_pages(box_config()["project"]["nav"])
    assert box_config()["project"]["site_dir"] == "site-box" and site["site_dir"] == "site"


def test_nothing_else_in_the_configuration_differs():
    site = tomllib.loads((ROOT / "zensical.toml").read_text())["project"]
    box = box_config()["project"]
    for key in set(site) - {"nav", "site_dir", "exclude_docs", "theme"}:
        assert site[key] == box[key], key
    assert {k: v for k, v in site["theme"].items() if k != "custom_dir"} == box["theme"]


def test_a_page_other_than_the_brand_one_links_to_nothing_the_box_leaves_out():
    patterns = box_config()["project"]["exclude_docs"].split()
    link = re.compile(r"\]\(([^)#]+)(?:#[^)]*)?\)|(?:src|href)=\"([^\"#]+)\"")
    for page in DOCS.rglob("*.md"):
        rel = page.relative_to(DOCS).as_posix()
        if excluded(rel, patterns):
            continue
        for m in link.finditer(page.read_text()):
            target = m.group(1) or m.group(2)
            if "://" in target or target.startswith(("mailto:", "/")):
                continue
            there = (page.parent / target).resolve()
            if DOCS in there.parents and there.exists():
                assert not excluded(there.relative_to(DOCS).as_posix(), patterns), f"{rel} links to {target}"


def test_a_changed_configuration_is_refused_rather_than_shipping_the_kit_again():
    text = (ROOT / "zensical.toml").read_text()
    for broken in (text.replace('"brand/README.md"', '"brand/index.md"'), text.replace("brand/build/\n", ""),
                   text.replace('site_dir = "site"', 'site_dir = "out"'),
                   text.replace('custom_dir = "tools/docs-theme"\n', "")):
        with pytest.raises(SystemExit):
            docs_box.derive(broken)


def test_the_package_builds_and_copies_the_box_site_and_the_website_the_full_one():
    deb = (ROOT / "packaging" / "build-deb.sh").read_text()
    assert re.search(r"^make docs-box$", deb, re.M) and "cp -r site-box/. " in deb
    assert not re.search(r"^make docs$", deb, re.M) and "cp -r site/." not in deb
    site = (ROOT / "tools" / "build-website.sh").read_text()
    assert re.search(r"^make docs$", site, re.M) and "cp -r site public/docs" in site


def test_the_box_target_is_strict_and_hashes_what_it_ships():
    make = (ROOT / "Makefile").read_text()
    target = make[make.index("docs-box: "):]
    target = target[:target.index("\n\n")]
    assert "build --strict --clean -f zensical-box.toml" in target
    assert "tools/docs_csp.py site-box" in target and "tools/docs_box.py zensical-box.toml" in target
