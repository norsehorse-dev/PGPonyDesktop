# packaging/apt

`pgpony.gpg` is the PGPony release key as a binary keyring, the form apt's `signed-by` reads.
CI puts it inside the `.deb` (`tools/linux-deb-apt-source.py`), and the package copies it to
`/usr/share/keyrings/pgpony.gpg` when it adds the PGPony apt repository to a computer.

It is the public key only. Make it again whenever the release key changes or its expiry is
extended, and commit the result:

```sh
gpg --export --export-options export-minimal A0CBC8F65AACE56F1C5B767753F9798E4919DE62 > packaging/apt/pgpony.gpg
gpg --show-keys packaging/apt/pgpony.gpg
```

The release build fails when this file is missing, armored, or holds another key. A package
built with an expired key still installs, but apt then refuses the repository until a package
with the renewed key is installed by hand.
