# Security

swirlgate is a firewall: a flaw in it can expose a whole network. Please report vulnerabilities
privately, not in a public issue.

- **How:** GitHub's private vulnerability reporting — the repository's *Security* tab →
  *Report a vulnerability*. If that is not possible, e-mail **security@swirlgate.org**.
- **What helps:** the version (`swirlgate --version`, `dpkg-query -W swirlgate`, or the console's footer once you are signed in), the config section
  involved, steps to reproduce, and what an attacker gains.
- **What to expect:** an acknowledgement within a few days; a fix is released as a new version on the
  usual update path, and the advisory is published with it.

Supported: the latest release only (the project is pre-1.0).

## The apt repository's signing key

Packages on `apt.swirlgate.org` are signed with one key, *Swirlgate archive signing key
<archive@swirlgate.org>*:

```
EF0F BDF7 392B 7850 12A0  8736 61FF EF38 2A0E E97D
```

Its signing subkey is `1F89 2C55 98A7 9207 16C6  E916 4520 E914 4B7F 3AD8`. The key file is `packaging/apt/swirlgate.gpg` in the repository and
`https://apt.swirlgate.org/swirlgate.gpg` on the host; `gpg --show-keys <file>` must print the fingerprint above.

## Dependencies and their version numbers

swirlgate installs no Python library of its own on a box. The package depends on Debian's packages
(`python3-fastapi`, `python3-starlette`, `python3-python-multipart` and the rest), and Debian's security
team fixes those in place: the fix arrives with the box's nightly security updates, and the upstream
version number stays the same. `pyproject.toml` pins the development environment to the versions Debian
stable ships, so that tests run against what a box runs.

A scanner that reads `pyproject.toml` therefore reports advisories for version numbers that Debian has
already patched. To see what a box really has, compare the advisory with
[Debian's security tracker](https://security-tracker.debian.org/tracker/) for the release the box runs,
and with `apt policy <package>` on the box.

Where Debian leaves an advisory open, swirlgate looks at whether the console can be reached by it. The
form parser is the case today: the console's
[request-body guard](docs/explanation/hardening.md#in-place-the-request-body-guard) refuses the inputs
those advisories need before the parser sees them.
