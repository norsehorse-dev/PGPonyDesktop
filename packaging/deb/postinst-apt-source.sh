# --- PGPony apt source: begin (packaging/deb/postinst-apt-source.sh) ---
# On a first install, or the first upgrade from a version older than 4.0.0, add the PGPony apt
# repository when the config script's question was answered yes. A source list that is already
# there is left alone, and one the user removed later is not put back. The keyring is copied out
# of the package only for a source list this package wrote, and refreshed on every upgrade so a
# new release key reaches it. Both stay when the package is removed and go when it is purged.
if [ "$1" = configure ]; then
    . /usr/share/debconf/confmodule
    pgpony_list=/etc/apt/sources.list.d/pgpony.list
    pgpony_keyring=/usr/share/keyrings/pgpony.gpg
    pgpony_packaged_keyring=@APPROOT@/lib/apt/pgpony.gpg
    if [ -z "$2" ] || dpkg --compare-versions "$2" lt 4.0.0; then
        db_get pgpony/add-repository || RET=false
        if [ "$RET" = true ] && [ -d /etc/apt/sources.list.d ] && [ -f "$pgpony_packaged_keyring" ] \
            && [ ! -e "$pgpony_list" ] && [ ! -e /etc/apt/sources.list.d/pgpony.sources ]; then
            install -D -m 644 "$pgpony_packaged_keyring" "$pgpony_keyring"
            printf '%s\n' \
                '# Added by the pgpony package. Purging the package removes this file.' \
                "deb [signed-by=$pgpony_keyring] https://pgpony.app/apt stable main" \
                > "$pgpony_list"
            chmod 644 "$pgpony_list"
        fi
    fi
    if [ -f "$pgpony_list" ] && [ -f "$pgpony_packaged_keyring" ] \
        && grep -q '^# Added by the pgpony package' "$pgpony_list"; then
        install -D -m 644 "$pgpony_packaged_keyring" "$pgpony_keyring"
    fi
    db_stop || true
fi
# --- PGPony apt source: end ---
