#!/bin/sh
set -eu

[ "$#" -eq 3 ] || { printf '%s\n' 'Usage: render-units.sh UNIT_SOURCE UNIT_DESTINATION BIN_DIR' >&2; exit 1; }
source_dir=$1
destination=$2
bin_dir=$3
case "$bin_dir" in
    /*[!a-zA-Z0-9/_-]*|[!/]*) printf '%s\n' 'Invalid service binary directory' >&2; exit 1 ;;
    /*) ;;
    *) exit 1 ;;
esac

mkdir -p -- "$destination"
{
    echo '# Managed by the SafeHome package installation'
    sed -e '/^ConfigurationDirectory/d' \
        -e 's|^EnvironmentFile=|EnvironmentFile=-|' \
        -e "s|/opt/netguard/venv/bin/netguard|$bin_dir/netguard|" \
        -e 's| run$| run --require-authorized-scope|' \
        "$source_dir/netguard.service"
} > "$destination/netguard.service"

{
    echo '# Managed by the SafeHome package installation'
    sed -e '/^ConfigurationDirectory/d' \
        -e '/^EnvironmentFile=/d' \
        -e 's|^Type=simple$|Type=exec|' \
        -e "s|/opt/netguard/venv/bin/netguard|$bin_dir/netguard|" \
        -e '/^ExecStart=/i ReadWritePaths=/var/lib/netguard-credentials' \
        -e "/^ExecStart=/i ExecStartPre=$bin_dir/netguard-init-token /var/lib/netguard-credentials/api-token" \
        -e 's| web$| web --token-file /var/lib/netguard-credentials/api-token|' \
        "$source_dir/netguard-web.service"
} > "$destination/netguard-web.service"
