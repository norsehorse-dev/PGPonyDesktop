# Releasing PGPony Desktop

Each release ships nine artifacts: two signed and notarized **`.dmg`**s (macOS, Apple silicon and
Intel), an
**`.msi`** (Windows, x64), and six for Linux: a **`.deb`**, a portable **`.tar.gz`** and an
**`.AppImage`**, each for both **x86_64** and **ARM64** — plus a detached `.asc` for every one of
them and a signed `SHA256SUMS` covering the lot. Arch Linux is served separately by the
`pgpony-bin` AUR package, which pulls the tarballs (see §7).

The x86_64 `.deb` keeps its historic asset name, `PGPony-linux.deb`. Only the ARM one carries an
architecture suffix, so links published before 1.0.3 keep working.

`jpackage` only builds for the OS it runs on, so the work is split:

| Where | What |
| --- | --- |
| **CI**, on a tag push | the six Linux artifacts + the `.msi`, into a **draft** release |
| **Your Mac** | both `.dmg`s (the Intel one under Rosetta 2), notarization, every PGP signature, and publishing the draft |

**This repository holds no secrets.** The Developer ID certificate never reaches a hosted
runner, and neither does the PGP release key — which, for an OpenPGP application signing its own
releases, is the point. This is also the plan of record (§D0-5: "CI producing unsigned
artifacts, signing done locally at release time").

## 1. Before tagging

Bump **both** version numbers, and check they agree:

- `AppVersion.VERSION` in `src/main/kotlin/com/pgpony/desktop/Config.kt`
- `packageVersion` in `build.gradle.kts`

They had silently drifted before D13 — the bundle said `1.0.0` while the app reported
`1.0.0-dev.D1`, and that string is also written into every `.pgpony` backup as `appVersion`
metadata. Nothing warns you; it is visible only in a built `Info.plist`.

Then make sure everything is committed and pushed. A tag on a tree with uncommitted work
produces a release that does not contain it.

```sh
git status --short
git push
```

## 2. Tag — CI builds the Linux artifacts and the msi

```sh
git tag v1.0.3
git push origin v1.0.3
sleep 15
gh run watch $(gh run list --workflow=release.yml --limit 1 \
  --json databaseId --jq '.[0].databaseId')
```

The `sleep` matters: `gh run list` fires before the new run registers and happily hands you the
*previous* run's id, which then reports success for work you are not watching.

Three build jobs now — `linux (x86_64)`, `linux (aarch64)` and `windows`. The two Linux legs are
one matrix job, deliberately: an ARM lane maintained as a copy of the x86_64 lane drifts, and a
lane that drifts is a lane whose assertions quietly stop covering it.

`ubuntu-24.04-arm` runners are GA and free on public repositories. jpackage cannot cross-compile,
so the ARM artifacts genuinely require an ARM machine — there is no flag that avoids this.

This opens a **draft** release with the two installers attached. Draft is deliberate: a release
published with one installer missing, no signatures and no `SHA256SUMS` is visible to anyone
watching the repo, and `/desktop` would start linking assets that are not there.

CI also runs two checks whose failure a green build would otherwise hide:

- `dpkg-deb -f … Depends` must mention `pcsc`. The dependency is injected through the jpackage
  task's `freeArgs` because Compose's `linux {}` block has no dependency field, and that lookup
  degrades to a silent no-op if the property ever moves. Hardware keys are dead without it.
- the `.desktop` entry must carry a `MimeType` line — the OS half of the D9 file-association
  work, without which `DesktopFileRouter` never gets handed a file.

## 3. On the Mac — the dmg

Keep the four notarization values in a file outside the repo, `chmod 600`:

```sh
source ~/.pgpony-release-env
./gradlew clean notarizeDmg -Pcompose.desktop.mac.notarization.teamID="$NOTARIZATION_TEAM_ID"
xcrun stapler validate build/compose/binaries/main/dmg/PGPony-*.dmg
```

Expect several minutes of apparent inactivity at the notarization step. That is Apple's service,
not a hang.

Gotchas, all three learned the hard way and all three still current:

- `MACOS_SIGN_IDENTITY` must be the certificate **name**, not its SHA-1 hash — Compose looks it
  up by name and fails with "Could not find certificate for …" otherwise.
- Only **one** `Developer ID Application` certificate may be in the keychain, or codesign reports
  "multiple matching certificates". List them with `security find-identity -v -p codesigning`
  and delete keyless extras with `security delete-certificate -Z <hash>`.
- The team ID goes through `-Pcompose.desktop.mac.notarization.teamID=…`. The DSL `teamId`
  property does not exist in Compose 1.11.1.

**The dmg container is deliberately unsigned.** Compose signs the `.app`, notarizes it, and
staples the ticket to the disk image without signing the wrapper. That is why
`spctl -a -t open --context context:primary-signature` **rejects** a perfectly good release with
`source=no usable signature` — it is asking an unsigned container a signature question. The
checks that mean something are the app inside it, and a quarantined open:

```sh
hdiutil attach build/compose/binaries/main/dmg/PGPony-*.dmg -nobrowse -mountpoint /tmp/pgponydmg
spctl -a -t exec -vv /tmp/pgponydmg/PGPony.app
hdiutil detach /tmp/pgponydmg
```

That must print `accepted` and `source=Notarized Developer ID`. Then move it out of `build/`,
because the Intel build below starts with `clean`:

```sh
mkdir -p ~/pgpony-release
cp build/compose/binaries/main/dmg/PGPony-*.dmg ~/pgpony-release/PGPony-macOS.dmg
```

### The Intel dmg

Built on the same Mac under Rosetta 2, by running the same Gradle build on an x86_64 JDK 17.
Everything Compose picks per machine (the Skiko natives, the bundled runtime, the launcher)
follows the JDK's architecture. One-time setup: Rosetta 2, and an x86_64 JDK 17 (the Temurin
17 macOS x64 `.tar.gz`) unpacked outside the repository, for example under `~/jdks`.

```sh
source ~/.pgpony-release-env
X64_JDK=~/jdks/jdk-17.0.20.1+1/Contents/Home packaging/macos/build-intel-dmg.sh notarizeDmg -Pcompose.desktop.mac.notarization.teamID="$NOTARIZATION_TEAM_ID"
xcrun stapler validate ~/pgpony-release/PGPony-macOS-intel.dmg
```

The script refuses a JDK that is not x86_64, and after the build it mounts the dmg and fails if
any native file in the app is not x86_64 or the bundled Skiko runtime is not `macos-x64`. It
leaves the result in `~/pgpony-release/PGPony-macOS-intel.dmg`. Run the same `spctl` check on
it as above. The x86_64 app runs on the Apple silicon Mac through Rosetta, which is the smoke
test available here; nobody has run it on Intel hardware before the first release.

### The macOS portable zips (3.1.0)

Portable mode (PLANNING_DESKTOP_3_1_0.md, 3e) ships as a zip per Mac: the notarized app beside an
empty `PGPony-data` folder. The script copies the app out of each finished dmg, staples the app
itself (a zip has no dmg to carry the ticket, and a portable copy may be opened offline), checks it
with Gatekeeper and zips it:

```sh
zsh packaging/release/make-portable-macos.sh ~/pgpony-release/PGPony-macOS.dmg ~/pgpony-release/PGPony-macOS-portable.zip
zsh packaging/release/make-portable-macos.sh ~/pgpony-release/PGPony-macOS-intel.dmg ~/pgpony-release/PGPony-macOS-intel-portable.zip
```

Both runs must print `accepted` and `source=Notarized Developer ID`. CI builds the Windows portable
zip itself (from the installed msi image, then checks that nothing lands in `%APPDATA%` or the
registry), and a portable tarball per Linux architecture (checking nothing lands in
`~/.local/share/pgpony` or `~/.java`). The plain tarball and the AppImage also turn portable when a
`PGPony-data` folder sits beside them.

## 4. Assemble, sign, publish

Pull CI's files down beside the four Mac files, then sign all fourteen together so `SHA256SUMS`
covers the exact bytes that ship.

Start from a clean `~/pgpony-release` (3.1.0): the previous release's `.asc` files, `SHA256SUMS` and
`ci` folder collide with the download and make gpg stop to ask about every signature. Archive the
old folder as `~/pgpony-release-<old version>` before section 3, or move the four new Mac files
out of it, archive it, and move them back.

```sh
mkdir -p ~/pgpony-release && cd ~/pgpony-release
gh release download v1.0.3 --repo norsehorse-dev/PGPonyDesktop --dir .
# PGPony-macOS.dmg and PGPony-macOS-intel.dmg are already here from section 3.

FILES=(
  PGPony-macOS.dmg
  PGPony-macOS-intel.dmg
  PGPony-macOS-portable.zip
  PGPony-macOS-intel-portable.zip
  PGPony-linux.deb
  PGPony-linux-x86_64.tar.gz
  PGPony-linux-x86_64-portable.tar.gz
  PGPony-x86_64.AppImage
  PGPony-linux-arm64.deb
  PGPony-linux-aarch64.tar.gz
  PGPony-linux-aarch64-portable.tar.gz
  PGPony-aarch64.AppImage
  PGPony-windows.msi
  PGPony-windows-portable.zip
)
```

### Check CI's bytes before you sign them

Your signature is what users check, so it has to cover bytes you have reason to trust, not just
whatever the hosted runner handed back. Two checks, both before any `gpg` command.

**Same bytes as CI built.** The draft job keeps the sha256 of every file it attached as a run
artifact named `ci-sha256sums`:

```sh
RUN=$(gh run list --repo norsehorse-dev/PGPonyDesktop --workflow=release.yml --branch v1.0.3 \
  --limit 1 --json databaseId --jq '.[0].databaseId')
gh run download "$RUN" --repo norsehorse-dev/PGPonyDesktop -n ci-sha256sums --dir ci
shasum -a 256 -c ci/CI-SHA256SUMS
```

Every line must say `OK`. This catches a draft asset that was replaced after the build. It cannot
catch a build that was tampered with while it ran, which is what the next check is for.

**Same app as the tag.** Rebuild the tarball from the tag on a machine you control and compare
the app inside it with CI's. Use the Debian VM and the tarball for its architecture (aarch64 on
an Apple silicon Mac), with JDK 17 like CI:

```sh
# in the Debian VM
git clone --branch v1.0.3 --depth 1 https://github.com/norsehorse-dev/PGPonyDesktop.git
cd PGPonyDesktop
./gradlew createDistributable
tar -czf ../local.tar.gz -C build/compose/binaries/main/app PGPony
# copy CI's PGPony-linux-aarch64.tar.gz, PGPony-linux-arm64.deb and PGPony-aarch64.AppImage
# into this folder (scp from the Mac, which is the .1 address on the VM's VMware network), then
packaging/release/compare-builds.sh PGPony-linux-aarch64.tar.gz ../local.tar.gz
packaging/release/compare-builds.sh PGPony-linux-aarch64.tar.gz PGPony-linux-arm64.deb
packaging/release/compare-builds.sh PGPony-linux-aarch64.tar.gz PGPony-aarch64.AppImage
```

`compare-builds.sh` compares every jar in `lib/app`, entry by entry, by content: PGPony's own
code and every library it ships. Jar timestamps and entry order are ignored, since a rebuild
differs in those alone. The launcher config beside them (`lib/app/PGPony.cfg`: classpath, main
class, JVM options) must match exactly. The first command shows CI built what the tag says; the other two show
the `.deb` and AppImage steps added nothing to the app (the AppImage needs `squashfs-tools` in
the VM). Each must end with `All N jars in lib/app match.` A `DIFFERS` line means stop: do not
sign until you know why. `--all` also lists other files that differ, for information only; the
bundled Java runtime and the native launcher come from whichever JDK did the build.

What this cannot catch is a poisoned library on Maven Central or the Gradle plugin portal: both
builds download the same one. Gradle dependency verification (`gradle/verification-metadata.xml`)
is what closes that: every artifact the build downloads is pinned there by sha256, so a changed
library fails the build on both machines instead of shipping.

### Dependency verification

Regenerate the metadata after changing any dependency or plugin version, then review the diff:

```sh
export GRADLE_USER_HOME=$(mktemp -d)
rm gradle/verification-metadata.xml
./gradlew --write-verification-metadata sha256 build createDistributable
./gradlew -PallPlatforms --write-verification-metadata sha256 resolveRuntimeClasspath
unset GRADLE_USER_HOME
```

The empty Gradle home is not optional. With a warm cache Gradle skips some of the poms it reads
on a cold one (it already knows which version wins), so metadata written from your usual cache
can miss files that CI, starting cold, does fetch and then refuses. That is how the first 3.0.0
CI run failed on `kotlinx-coroutines-bom-1.8.0.pom`.

The first run covers everything this Mac's build resolves, KSP's processor and Compose's
runtime check included (a `help` run resolves almost none of it). The second adds the Compose
and Skiko natives for the platforms this Mac does not build for: Linux, Windows and Intel Mac.
Without it CI fails verification on those. Checksums only, no signature keys, so the offline
Flatpak build verifies the same way with nothing to download.

The x86_64 artifacts are built by the same matrix steps as the aarch64 ones, and the `.msi` only
on CI's Windows runner, so neither has an independent rebuild here yet.

### Sign

```sh
shasum -a 256 $FILES > SHA256SUMS
cat SHA256SUMS
for f in $FILES SHA256SUMS; do
  gpg -u A0CBC8F65AACE56F1C5B767753F9798E4919DE62 --armor --detach-sign "$f"
done
for f in $FILES SHA256SUMS; do
  gpg --verify "$f.asc" "$f"
done
shasum -a 256 -c SHA256SUMS
```

An ARRAY, not a space-separated string. This shell is zsh, and zsh does not word-split an
unquoted `$var` the way bash does — `FILES="a b c"` followed by `shasum $FILES` passes one
filename made of all three names joined, and every command in this block then fails in a way
that looks like the files are missing. An array expands to separate words in zsh.

The explicit `-u` is not decoration either: a bare `gpg --detach-sign` failed with "no default
secret key" during the 1.0.1 cycle. Fifteen signatures since 3.1.0 (fourteen files and
SHA256SUMS): check the `gpg --verify` loop printed fifteen `Good signature` lines before going
any further.

Verify before publishing, not after. A signature that does not check out is worse than none.

Check the upload before publishing, too. In 3.1.0 `gh release upload` hit "connection reset by
peer" on the first dmg, the next lines published the release anyway, and the four Mac files were
missing from a public release for hours. Run the upload on its own, then count the assets: 30
since 3.1.0 (fourteen files, their fourteen `.asc`, `SHA256SUMS` and `SHA256SUMS.asc`). A reset
upload is safe to repeat with `--clobber`.

```sh
gh release view v1.0.3 --repo norsehorse-dev/PGPonyDesktop --json assets --jq '.assets | length'
```

```sh
gh release upload v1.0.3 PGPony-macOS.dmg PGPony-macOS-intel.dmg PGPony-macOS-portable.zip PGPony-macOS-intel-portable.zip *.asc SHA256SUMS \
  --repo norsehorse-dev/PGPonyDesktop
gh release edit v1.0.3 --draft=false --latest --repo norsehorse-dev/PGPonyDesktop
```

`--latest` is load-bearing. `releases/latest/download/…` — the stable, versionless URLs handed
out in the README and used by anyone scripting an install — resolve to whichever release carries
the "latest" flag, not to the newest tag. A release published without it leaves those links
pointing at the previous version, silently and indefinitely.

Keep `~/pgpony-release` until the site steps below are done — the checksums are needed there.

## 5. After the release — the site

None of this is automated, and all of it is easy to forget. `/desktop` shows "publishing in
progress" until the checksums land, so the page stays honest if you stop halfway.

1. **Fill `downloads/desktop.json`**: `version`, `released`, `tag`, `notes`, and every
   `sha256`: the four in `artifacts`, the five in `linux_extra` and, since 3.1.0, the five in
   `portable`. Take them from `SHA256SUMS` with a script, not by hand (3.1.0 used a one-off
   script that refuses a missing or malformed checksum). The readiness gate keys on the
   `artifacts` checksums being 64 hex characters; anything else and the page keeps showing the
   holding text. The other two lists are gated row by row. `tag` is what builds the GitHub
   download URLs, so a stale `tag` means dead links.
2. **Upload the mirror.** Clearnet visitors get GitHub, but the `.onion` and `.i2p` front doors
   are served local copies, because sending a Tor user to a clearnet host defeats the point.
   Copy all fourteen files, their `.asc` files, `SHA256SUMS` and `SHA256SUMS.asc` into the local
   clone's `downloads/` and from there to `/var/www/pgpony/downloads/` through `/tmp`
   (`sudo install -m 644` for each file). About 1.9 GB per release since 3.1.0.
3. **Deploy.** The local site tree (`~/pgpony`) is a clone, not the server:

```sh
chmod 644 downloads/desktop.json
scp downloads/desktop.json apps:/tmp/
ssh apps 'sudo cp /tmp/desktop.json /var/www/pgpony/downloads/desktop.json \
  && sudo chmod 644 /var/www/pgpony/downloads/desktop.json \
  && rm -f /tmp/desktop.json'
```

4. **Check `/desktop`** flips from the holding text to four working download buttons with
   checksums beneath them, and the Linux and portable tables below them.
5. **winget:** PGPony has never been submitted to winget. `winget/1.0.0` is a draft from 1.0.0
   that was never sent; there is no winget step in a release.

### The apt repository (4.0.0)

`pgpony.app/apt/` is an apt repository signed with the release key, so `apt upgrade` brings a
`.deb` install up to date. It is built on the Mac after section 4, from the two `.deb` files that
`SHA256SUMS` already covers, because the release key signs here. `tools/build-apt-repo.py` needs
Python 3 and the `zstd` command (`brew install zstd`): CI's `dpkg-deb` compresses the control
archive with zstd.

Build the tree, sign `Release` both ways, add the keyring and check it. The output folder must
not exist yet, which a clean `~/pgpony-release` guarantees:

```sh
cd ~/pgpony-release
python3 ~/Apps/PGPonyDesktop/tools/build-apt-repo.py --out apt PGPony-linux.deb PGPony-linux-arm64.deb
gpg -u A0CBC8F65AACE56F1C5B767753F9798E4919DE62 --clearsign -o apt/dists/stable/InRelease apt/dists/stable/Release
gpg -u A0CBC8F65AACE56F1C5B767753F9798E4919DE62 --armor --detach-sign -o apt/dists/stable/Release.gpg apt/dists/stable/Release
gpg --export A0CBC8F65AACE56F1C5B767753F9798E4919DE62 > apt/pgpony.gpg
gpg --verify apt/dists/stable/InRelease
gpg --verify apt/dists/stable/Release.gpg apt/dists/stable/Release
python3 ~/Apps/PGPonyDesktop/tools/build-apt-repo.py --check apt
grep -A1 '^Filename' apt/dists/stable/main/binary-amd64/Packages
```

Both `gpg --verify` lines must say Good signature, and `--check` must end with `ok:` and no
"not signed yet" line. `pgpony.gpg` is the binary export, not armored: that is what `signed-by`
in a source list reads. The two SHA-256 values in `Packages` are the ones in `SHA256SUMS`.

Upload it. The pool only ever gains files, so the previous version's `.deb` stays on the server.
The previous index is kept as `dists.prev`, which is what a rollback puts back:

```sh
cd ~/pgpony-release
tar -cf /tmp/pgpony-apt.tar apt
scp /tmp/pgpony-apt.tar apps:/tmp/
ssh apps 'set -e
rm -rf /tmp/apt-new && mkdir /tmp/apt-new && tar -xf /tmp/pgpony-apt.tar -C /tmp/apt-new
sudo mkdir -p /var/www/pgpony/apt/pool
sudo cp -R /tmp/apt-new/apt/pool/. /var/www/pgpony/apt/pool/
sudo install -m 644 /tmp/apt-new/apt/pgpony.gpg /var/www/pgpony/apt/pgpony.gpg
sudo rm -rf /var/www/pgpony/apt/dists.prev
if [ -d /var/www/pgpony/apt/dists ]; then sudo mv /var/www/pgpony/apt/dists /var/www/pgpony/apt/dists.prev; fi
sudo cp -R /tmp/apt-new/apt/dists /var/www/pgpony/apt/dists
sudo chmod -R a+rX /var/www/pgpony/apt
rm -rf /tmp/apt-new /tmp/pgpony-apt.tar'
rm /tmp/pgpony-apt.tar
```

The pool goes up before the index, so apt never reads an index that names a file the server
does not have yet. Between the `mv` and the `cp` the index is missing for a moment; an
`apt update` in that moment fails and works on the next try.

Check it from the Mac, then from a Linux machine that has the repository added:

```sh
curl -fsS https://pgpony.app/apt/dists/stable/InRelease | gpg --verify
curl -fsS https://pgpony.app/apt/pgpony.gpg | gpg --show-keys
curl -fsSI https://pgpony.app/apt/dists/stable/main/binary-amd64/Packages.gz
```

```sh
sudo apt update
apt policy pgpony
sudo apt upgrade
```

The first `curl` must say Good signature and the third must answer 200 with a length, not the
site's own not-found page. A 403 there is the server's `deny-secrets.conf`, which refuses every
`.gz` on every site: the exception for the index is `/etc/apache2/conf-available/pgpony-apt.conf`
(a `LocationMatch` on `^/apt/dists/.*\.gz$` with `Require all granted`), added at the 4.0.0 release.
The same rule refuses `.tar.gz` and `.zip` under `/downloads/`, so the mirror's tarballs and portable
zips need their own exception (`pgpony-downloads.conf`). `apt policy pgpony` must name the new version as the candidate.

**Rolling back a bad release.** Put the previous index back. New installs and upgrades then get
the previous version again:

```sh
ssh apps 'set -e
sudo mv /var/www/pgpony/apt/dists /var/www/pgpony/apt/dists.bad
sudo mv /var/www/pgpony/apt/dists.prev /var/www/pgpony/apt/dists'
```

This does not downgrade anyone: apt never moves an installed package to a lower version on its
own. A machine that already took the bad version keeps it until a higher version is published,
so the real fix for those users is the next release. `Release` carries no `Valid-Until`, which is
why the older signed index is still accepted.

## 6. Verification checklist

Artifacts:

- [ ] `gpg --verify` each `.asc`, and `SHA256SUMS.asc` against `SHA256SUMS`
- [ ] `shasum -a 256 -c SHA256SUMS` passes (macOS has no `sha256sum`; the format is identical,
      so Linux users verifying later can still use `sha256sum -c`)
- [ ] the published checksums match what `downloads/desktop.json` claims
- [ ] the apt repository (4.0.0): `InRelease` from the site verifies with the release key, and
      `apt policy pgpony` on a machine with the repository names the new version
- [ ] `dpkg-deb -f PGPony-linux.deb Depends` mentions `pcsc` — and the same for
      `PGPony-linux-arm64.deb`. CI asserts both, but the ARM lane is the newer one
- [ ] the portable tarball extracts and `PGPony/bin/PGPony version` prints (CI asserts this on
      both arches; do it once by hand on a real machine before the first ARM release)
- [ ] the AppImage is executable and runs — `chmod +x` then `./PGPony-x86_64.AppImage version`.
      On a desktop with FUSE it should also launch the GUI by double-click
- [ ] a CLI verb PRINTS on every OS — `pgpony version`, and `pgpony-cli version` on Windows.
      1.0.0 shipped a Windows build whose only launcher was GUI-subsystem, so the whole CLI was
      silent there and no check noticed
- [ ] `pgpony card-info` (`pgpony-cli card-info` on Windows) reports the expected readers

macOS:

- [ ] `xcrun stapler validate` on the dmg
- [ ] `spctl -a -t exec -vv` on the app inside the mounted dmg says `Notarized Developer ID`
- [ ] a quarantined dmg opens with no dialog, and the app launches from `/Applications`
      without a prompt
- [ ] a hardware key still works — the hardened runtime restricts library loading at runtime, so
      this cannot be inferred from a clean notarization

Every OS:

- [ ] clean-machine install with **no JDK present**
- [ ] double-clicking a `.pgpony`, a `.asc` and a `.gpg` opens PGPony and routes to the right
      screen — the runtime routing shipped in D9, this proves the OS registration from D13
- [ ] Gatekeeper / SmartScreen behaviour recorded for the release notes

Site:

- [ ] `php api/migrate_add_desktop_linux.php` has been run on the server. The ENUM and
      `track-click.php`'s allowlist must agree — a value accepted by the allowlist but missing
      from the ENUM throws on INSERT and the click is lost, not degraded
- [ ] every download link on `/desktop` files the right value in the daily click report:
      `desktop_macos`, `desktop_macos_intel` (new in 3.0.0: the ENUM and the allowlist both
      need it), `desktop_linux`, `desktop_linux_arm`, `desktop_linux_tar`,
      `desktop_linux_appimage`, `desktop_aur`, `desktop_windows`, `desktop_sig`. The arm64 `.deb`
      is the one to check by hand: its rule must be tested before the generic `.deb` rule, and
      reversed it files ARM downloads as x86_64 with nothing in the data marking the ambiguity
- [ ] the Desktop badge on the homepage files `desktop`

## 7. Arch Linux — the AUR package

`pgpony-bin` is published separately from the GitHub release and **must go out after it**. The
PKGBUILD fetches the release tarballs by tag, and PGPony's releases open as drafts: push to the
AUR while the release is still a draft and every user's `makepkg` gets a 404.

Sources live in `packaging/aur/` (`PKGBUILD`, `.SRCINFO`, `pgpony.desktop`, plus `README.md`
explaining the dependencies). The AUR repository itself holds only `PKGBUILD` and `.SRCINFO`.

```sh
cd ~/pgpony-release
git clone ssh://aur@aur.archlinux.org/pgpony-bin.git
cp /Users/kevinstewart/Apps/PGPonyDesktop/packaging/aur/PKGBUILD pgpony-bin/
cp /Users/kevinstewart/Apps/PGPonyDesktop/packaging/aur/.SRCINFO pgpony-bin/
cd pgpony-bin
git add PKGBUILD .SRCINFO
git commit -m "pgpony-bin 1.0.3"
git push origin master
```

The AUR's default branch is **`master`**. A push to `main` is rejected outright.

Two things that are easy to get wrong here:

- **`pcsclite` is a hard dependency, not a nicety.** `javax.smartcardio` dlopens `libpcsclite` at
  runtime, so without it the app installs cleanly, starts, and every hardware-key feature fails
  with a PC/SC error that looks like a broken security key. This is the same reason the `.deb`
  declares `pcscd,libpcsclite1`. RelayPony's PKGBUILD needs only `fontconfig`; copying it
  verbatim would have shipped exactly that bug.
- **`.SRCINFO` is hand-written**, because it is maintained from a Mac with no Arch environment.
  `makepkg --printsrcinfo` is authoritative — if you have a container, regenerate and diff before
  pushing. `SKIP` checksums are acceptable for a first push; `updpkgsums` fills in real ones once
  the release assets exist.

## 8. Pinned build inputs

The release workflow only runs code that is pinned to exact bytes, so a tag moved upstream or a
rolling "continuous" download cannot change what ends up in a signed release.

- **GitHub Actions** are pinned to full commit SHAs in both workflows, with the tag they came
  from in a comment (`actions/checkout@<sha> # v5.1.0`). To move one, look the tag up and paste
  the SHA it prints, keeping the comment in step:

```sh
git ls-remote https://github.com/actions/checkout refs/tags/v5.1.0
```

  A line ending in `^{}` is the commit an annotated tag points at; use that one when it is there.
- **appimagetool and the type2 runtime** are pinned by version and sha256 in
  `packaging/appimage/tools.pin`. The release build stops at "Fetch and verify appimagetool"
  while a sum is missing or does not match. To pin or move them:

```sh
packaging/appimage/pin-tools.sh            # the versions already in tools.pin
packaging/appimage/pin-tools.sh 1.9.1 20251108
git diff packaging/appimage/tools.pin
```

  The script downloads both architectures of each, checks the runtime's detached signature
  against the key in the type2-runtime repository when `gpg` is installed, and writes the sums.
  It runs nothing it downloads.
- **WiX** is installed at a fixed Chocolatey package version (`--version 3.14.1`), whose package
  carries the installer's checksum.
- **The Gradle wrapper** jar is checked against Gradle's published checksums on every run
  (`gradle/actions/wrapper-validation`).
- **Tokens.** Both workflows default to a read-only `GITHUB_TOKEN`; only the draft job asks for
  `contents: write`. Checkout runs with `persist-credentials: false`, so the token is not left in
  `.git/config` while Gradle, its plugins and jpackage run.
