# --- PGPony apt source: begin (packaging/deb/postrm-apt-source.sh) ---
# A purge removes the source list and keyring this package wrote, and forgets the answer. A plain
# remove keeps them, so "apt install pgpony" still works afterwards.
if [ "$1" = purge ]; then
    if [ -f /etc/apt/sources.list.d/pgpony.list ] \
        && grep -q '^# Added by the pgpony package' /etc/apt/sources.list.d/pgpony.list; then
        rm -f /etc/apt/sources.list.d/pgpony.list /usr/share/keyrings/pgpony.gpg
    fi
    if [ -e /usr/share/debconf/confmodule ]; then
        . /usr/share/debconf/confmodule
        db_purge || true
        db_stop || true
    fi
fi
# --- PGPony apt source: end ---
