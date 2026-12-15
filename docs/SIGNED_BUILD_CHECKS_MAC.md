# Signed build checks, macOS (4.0.0 plan section 2)

**Do every step below in a spare macOS user. Never open a signed 4.0.0 build in the account that holds
your real keys.** A packaged build seals every file in `keys/` on first start, and 3.1.1 and
`./gradlew run` cannot read a sealed folder. If that happens anyway, `pgpony unseal-key-files` is the
way back (see the end).

The build is made in the main account, because the signing identity lives there. It is only ever
started in the spare user.

## 0. Once: the spare user

System Settings, Users & Groups, Add User: a Standard user, here called `pgponytest`. Log in to it once
through fast user switching so it gets a login keychain.

## 1. Build and hand over (main account)

```sh
cd ~/Apps/PGPonyDesktop
source ~/.pgpony-release-env
./gradlew clean createDistributable
codesign -dv build/compose/binaries/main/app/PGPony.app
rm -rf /Users/Shared/PGPony-test
mkdir -p /Users/Shared/PGPony-test
ditto build/compose/binaries/main/app/PGPony.app /Users/Shared/PGPony-test/PGPony.app
```

Do not open the app here. Everything from step 2 on is in the spare user, where `P` stands for
`/Users/Shared/PGPony-test/PGPony.app/Contents/MacOS/PGPony`.

## 2. First start seals

Open `/Users/Shared/PGPony-test/PGPony.app`, generate one test key with a passphrase, quit.

```sh
security find-generic-password -s app.pgpony.desktop.keyfiles
head -c 8 ~/Library/Application\ Support/PGPony/keys/*
```

- [ ] The item exists, labelled "PGPony key file protection".
- [ ] Every file starts with `PGPonyKW`.
- [ ] About shows "Key files: Sealed with a key kept by" and the Keychain's name.
- [ ] No Keychain prompt appeared at any point.

## 3. Command line and git shim

```sh
P=/Users/Shared/PGPony-test/PGPony.app/Contents/MacOS/PGPony
$P list-keys
echo test | $P sign -a -
```

- [ ] Both work with no Keychain prompt (the same signed program reads its own item).
- [ ] The git signing shim, set up as the README says, signs one commit in a scratch repository with
      no Keychain prompt.

## 4. Locked keychain, no screen to ask on

From the main account, with Remote Login on:

```sh
ssh -o IdentitiesOnly=yes -o PreferredAuthentications=password pgponytest@localhost
security lock-keychain
/Users/Shared/PGPony-test/PGPony.app/Contents/MacOS/PGPony list-keys
echo $?
```

- [ ] It does not hang. It prints that the key store cannot be reached right now, and exits non-zero.
- [ ] After `security unlock-keychain`, `list-keys` works again and nothing was changed on disk.

## 5. Duress note

Settings, app lock, set a PGPony PIN and walk the duress PIN setup.

- [ ] The note about disk remnants is the sealed wording ("also sealed with a key kept by").

## 6. The key is gone

Quit the app.

```sh
security delete-generic-password -s app.pgpony.desktop.keyfiles
```

Open the app.

- [ ] A dialog titled "Key files cannot be opened" says the key is gone, and names Clear All Data and
      a backup as the way on. Note where Clear All Data can be reached from that state.
- [ ] `$P list-keys` prints the same reason and exits non-zero.
- [ ] Clear All Data, then start again: a new Keychain item, a new test key, sealed as in step 2.

## 7. The way back

```sh
$P unseal-key-files
head -c 27 ~/Library/Application\ Support/PGPony/keys/*.sec.asc
$P unseal-key-files --forget-key
security find-generic-password -s app.pgpony.desktop.keyfiles
```

- [ ] First run: every file unsealed, none failed, the key kept, and the warning that this copy seals
      again when opened.
- [ ] The secret key file starts with `-----BEGIN PGP PRIVATE KEY`.
- [ ] Second run: nothing left sealed, and the key removed; `security` no longer finds the item.

With a PGPony PIN set, `unseal-key-files` asks for it and needs a real terminal.

## 8. Afterwards

Delete `/Users/Shared/PGPony-test` and, when all of section 2's Mac checks are recorded in the plan,
the spare user. Record each result in `PLANNING_DESKTOP_4_0_0.md` section 2.
