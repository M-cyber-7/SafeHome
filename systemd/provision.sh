#!/bin/sh
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 022

die() {
    printf '%s\n' "$*" >&2
    exit 1
}

[ "$#" -eq 1 ] || die 'Usage: safehome-provision /path/to/web-default.yaml'
[ "$(id -u)" -eq 0 ] || die 'SafeHome system provisioning requires an administrator.'
for command_name in getent groupadd install mktemp mv nologin useradd; do
    command -v "$command_name" >/dev/null || die "Required command not found: $command_name"
done

credentials=/var/lib/netguard-credentials
config_dir=/etc/netguard
for directory in "$config_dir" "$credentials"; do
    [ ! -L "$directory" ] && { [ ! -e "$directory" ] || [ -d "$directory" ]; } \
        || die "Expected a real directory: $directory"
done

getent group netguard >/dev/null || groupadd --system netguard
getent group netguard-admin >/dev/null || groupadd --system netguard-admin
if ! getent passwd netguard >/dev/null; then
    useradd --system --gid netguard --home-dir /var/lib/netguard \
        --no-create-home --shell "$(command -v nologin)" netguard
fi
IFS=: read -r name password service_uid service_gid comment home service_shell <<EOF
$(getent passwd netguard)
EOF
IFS=: read -r name password netguard_gid members <<EOF
$(getent group netguard)
EOF
IFS=: read -r name password admin_gid members <<EOF
$(getent group netguard-admin)
EOF
[ -n "$service_uid" ] && [ "$service_uid" != 0 ] && [ "$service_gid" != 0 ] \
    && [ "$service_gid" = "$netguard_gid" ] && [ "${service_shell##*/}" = nologin ] \
    && [ -n "$admin_gid" ] && [ "$admin_gid" != 0 ] && [ "$admin_gid" != "$netguard_gid" ] \
    || die 'The existing netguard user or netguard-admin group cannot be used for SafeHome.'

install -d -m 0750 -o root -g netguard "$config_dir"
if [ ! -e "$config_dir/web.yaml" ] && [ ! -L "$config_dir/web.yaml" ]; then
    config_tmp=$(mktemp "$config_dir/.safehome.XXXXXXXX")
    install -m 0640 -o root -g netguard "$1" "$config_tmp"
    mv -T -- "$config_tmp" "$config_dir/web.yaml"
fi
install -d -m 2750 -o netguard -g netguard-admin "$credentials"
