#!/usr/bin/env python3
"""
linux-deb-apt-source.py: make the .deb offer the PGPony apt repository (4.0.0 plan section 3).

Run by CI on the unpacked .deb, in the step that already repacks it for the launcher wrap. It

  * puts the release key's keyring inside the app folder (<app root>/lib/apt/pgpony.gpg),
  * adds the debconf question (DEBIAN/templates) and the script that asks it (DEBIAN/config),
  * inserts packaging/deb/postinst-apt-source.sh and postrm-apt-source.sh into jpackage's own
    postinst and postrm, straight after their "set -e" line, so they run first,
  * adds the debconf dependency to Depends.

What the inserted scripts do, and when, is written at the top of each of them.

Running it twice on the same folder is refused: the scripts would be inserted twice.

Usage: tools/linux-deb-apt-source.py <unpacked deb folder> <app root inside it> <keyring file>
       e.g. tools/linux-deb-apt-source.py debwrap debwrap/opt/pgpony packaging/apt/pgpony.gpg
"""

import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PARTS = os.path.join(HERE, "..", "packaging", "deb")
MARK = "# --- PGPony apt source: begin"
DEBCONF = "debconf (>= 0.5) | debconf-2.0"


def fail(message):
    sys.exit("linux-deb-apt-source: " + message)


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def write(path, text, mode):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    os.chmod(path, mode)


def insert_after_set_e(script_path, snippet):
    text = read(script_path)
    if MARK in text:
        fail(f"{script_path} already has the apt source part")
    lines = text.split("\n")
    for index, line in enumerate(lines):
        if line.strip() == "set -e":
            lines[index + 1:index + 1] = ["", snippet.rstrip("\n"), ""]
            write(script_path, "\n".join(lines), 0o755)
            return
    fail(f"{script_path} has no 'set -e' line to insert after; jpackage's script changed")


def add_debconf_dependency(control_path):
    lines = read(control_path).split("\n")
    for index, line in enumerate(lines):
        if line.startswith("Depends:"):
            if "debconf" not in line:
                lines[index] = line.rstrip() + ", " + DEBCONF
            write(control_path, "\n".join(lines), 0o644)
            return
    fail(f"{control_path} has no Depends field")


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__.strip())
    deb_root, app_root, keyring = sys.argv[1:]
    control_dir = os.path.join(deb_root, "DEBIAN")
    for needed in (os.path.join(control_dir, "control"), os.path.join(control_dir, "postinst"),
                   os.path.join(control_dir, "postrm"), os.path.join(app_root, "lib")):
        if not os.path.exists(needed):
            fail(f"{needed} is missing")
    if not os.path.isfile(keyring) or os.path.getsize(keyring) == 0:
        fail(f"the keyring {keyring} is missing or empty (RELEASING.md says how it is made)")
    with open(keyring, "rb") as f:
        if f.read(5) == b"-----":
            fail(f"{keyring} is armored; apt's signed-by needs the binary export")

    installed_app_root = "/" + os.path.relpath(app_root, deb_root).replace(os.sep, "/")
    apt_dir = os.path.join(app_root, "lib", "apt")
    os.makedirs(apt_dir, exist_ok=True)
    os.chmod(apt_dir, 0o755)
    packaged_keyring = os.path.join(apt_dir, "pgpony.gpg")
    shutil.copyfile(keyring, packaged_keyring)
    os.chmod(packaged_keyring, 0o644)

    write(os.path.join(control_dir, "templates"), read(os.path.join(PARTS, "templates")), 0o644)
    write(os.path.join(control_dir, "config"), read(os.path.join(PARTS, "config")), 0o755)
    postinst = read(os.path.join(PARTS, "postinst-apt-source.sh")).replace("@APPROOT@", installed_app_root)
    insert_after_set_e(os.path.join(control_dir, "postinst"), postinst)
    insert_after_set_e(os.path.join(control_dir, "postrm"), read(os.path.join(PARTS, "postrm-apt-source.sh")))
    add_debconf_dependency(os.path.join(control_dir, "control"))
    print(f"apt source: keyring at {installed_app_root}/lib/apt/pgpony.gpg, question pgpony/add-repository, debconf in Depends")


if __name__ == "__main__":
    main()
