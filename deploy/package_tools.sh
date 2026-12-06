#!/bin/sh
# Run inside the verified Linux release image. Only the archive goes to stdout.
set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/lib" "$work/libexec" "$work/real"
BINS='/usr/local/bin/git /usr/local/bin/node /usr/local/libexec/git-core/git-remote-https'
for binary in $BINS; do
    cp -L "$binary" "$work/real/"
    ldd "$binary" | awk '/=> \// {print $3} /^[[:space:]]*\// {print $1}' | while read -r library; do
        cp -L "$library" "$work/lib/"
    done
done
cp /usr/local/bin/gitleaks /usr/local/bin/osv-scanner "$work/bin/"
cp /etc/ssl/certs/ca-certificates.crt "$work/"
cp -r /app/.devflow-tools/node_modules/typescript "$work/"
cat > "$work/bin/git" <<'GIT'
#!/bin/sh
root=${0%/bin/git}
export GIT_EXEC_PATH="$root/libexec" GIT_SSL_CAINFO="$root/ca-certificates.crt"
exec "$root/lib/ld-linux-x86-64.so.2" --argv0 "$root/real/git" --library-path "$root/lib" "$root/real/git" "$@"
GIT
cat > "$work/libexec/git-remote-https" <<'HTTPS'
#!/bin/sh
root=${0%/libexec/git-remote-https}
exec "$root/lib/ld-linux-x86-64.so.2" --argv0 "$root/real/git-remote-https" --library-path "$root/lib" "$root/real/git-remote-https" "$@"
HTTPS
cat > "$work/bin/node" <<'NODE'
#!/bin/sh
root=${0%/bin/node}
exec "$root/lib/ld-linux-x86-64.so.2" --argv0 "$root/real/node" --library-path "$root/lib" "$root/real/node" "$@"
NODE
chmod 755 "$work/bin/git" "$work/bin/node" "$work/libexec/git-remote-https"
tar -C "$work" -czf - .
