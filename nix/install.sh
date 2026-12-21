#!@bash@
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 022

die() {
    printf '%s\n' "$*" >&2
    exit 1
}

[[ $# -eq 0 ]] || die 'Usage: safehome-install'
[[ $EUID -eq 0 ]] || die 'Run safehome-install with sudo to register the system services.'
[[ -d /run/systemd/system ]] || die 'SafeHome installation requires a running systemd system manager.'
for command_name in flock getent groupadd install ln mkdir mktemp mv nologin readlink systemctl useradd; do
    command -v "$command_name" >/dev/null || die "Required command not found: $command_name"
done

install_safehome() {
    flock 9
    installer=$(readlink -f -- "$0")
    bundle=${installer%/bin/safehome-install}
    [[ $bundle =~ ^/nix/store/[a-z0-9]{32}-safehome-linux-installation$ ]] \
        || die 'Run the built installer from the Nix store.'
    profile=/nix/var/nix/profiles/safehome
    units=(netguard.service netguard-web.service)
    system_units=/etc/systemd/system
    credentials=/var/lib/netguard-credentials
    config_dir=/etc/netguard
    if [[ -e $profile || -L $profile ]]; then
        previous=$(readlink -f -- "$profile")
        [[ $previous =~ ^/nix/store/[a-z0-9]{32}-safehome-linux-installation$ ]] \
            || die "Existing Nix profile: $profile"
    fi

    link_paths=(
        /usr/local/bin/safehome
        /usr/local/share/applications/com.safehome.netguard.desktop
        /usr/local/share/icons/hicolor/512x512/apps/safehome.png
    )
    link_targets=(
        "$profile/bin/safehome"
        "$profile/share/applications/com.safehome.netguard.desktop"
        "$profile/share/icons/hicolor/512x512/apps/safehome.png"
    )

    for unit in "${units[@]}"; do
        path=$system_units/$unit
        if [[ -e $path || -L $path ]]; then
            [[ ! -L $path && -f $path ]] || die "Existing systemd unit: $path"
            IFS= read -r marker < "$path" || die "Cannot read existing systemd unit: $path"
            [[ $marker == '# Managed by the SafeHome Nix installer' ]] \
                || die "Existing systemd unit: $path"
        elif [[ $(systemctl show -p FragmentPath --value "$unit" 2>/dev/null) ]]; then
            die "Existing systemd unit: $unit"
        fi
    done
    for i in "${!link_paths[@]}"; do
        path=${link_paths[i]}
        if [[ -e $path || -L $path ]]; then
            [[ -L $path && $(readlink -- "$path") == "${link_targets[i]}" ]] \
                || die "Existing desktop installation path: $path"
        fi
    done
    for directory in "$config_dir" "$credentials"; do
        [[ ! -L $directory && ( ! -e $directory || -d $directory ) ]] \
            || die "Expected a real directory: $directory"
    done

    getent group netguard >/dev/null || groupadd --system netguard
    getent group netguard-admin >/dev/null || groupadd --system netguard-admin
    login_shell=$(command -v nologin)
    if ! getent passwd netguard >/dev/null; then
        useradd --system --gid netguard --home-dir /var/lib/netguard \
            --no-create-home --shell "$login_shell" netguard
    fi
    IFS=: read -r _ _ service_uid service_gid _ _ service_shell < <(getent passwd netguard)
    IFS=: read -r _ _ netguard_gid _ < <(getent group netguard)
    IFS=: read -r _ _ admin_gid _ < <(getent group netguard-admin)
    [[ $service_uid != 0 && $service_gid != 0 && $service_gid == "$netguard_gid" \
        && ${service_shell##*/} == nologin \
        && $admin_gid != 0 && $admin_gid != "$netguard_gid" ]] \
        || die 'The existing netguard user or netguard-admin group cannot be used for SafeHome.'

    install -d -m 0750 -o root -g netguard "$config_dir"
    if [[ ! -e $config_dir/web.yaml && ! -L $config_dir/web.yaml ]]; then
        # Only a loopback dashboard starts on fresh installs. The scanner requires explicit setup.
        config_tmp=$(mktemp "$config_dir/.safehome.XXXXXXXX")
        install -m 0640 -o root -g netguard "$bundle/share/netguard/web.yaml" "$config_tmp"
        mv -T -- "$config_tmp" "$config_dir/web.yaml"
    fi
    install -d -m 2750 -o netguard -g netguard-admin "$credentials"

    # Register the whole closure as a GC root before publishing any links to it.
    @nixEnv@ --profile "$profile" --set "$bundle"
    for unit in "${units[@]}"; do
        unit_tmp=$(mktemp "$system_units/.safehome.XXXXXXXX")
        install -m 0644 "$bundle/lib/systemd/system/$unit" "$unit_tmp"
        mv -T -- "$unit_tmp" "$system_units/$unit"
    done
    for i in "${!link_paths[@]}"; do
        path=${link_paths[i]}
        if [[ ! -L $path ]]; then
            mkdir -p -- "${path%/*}"
            ln -sT -- "${link_targets[i]}" "$path"
        fi
    done

    systemctl daemon-reload
    systemctl enable netguard-web.service
    systemctl restart netguard-web.service
    if systemctl is-active --quiet netguard.service; then
        systemctl restart netguard.service
    fi
    printf '%s\n' 'SafeHome installed. Check the dashboard with systemctl status netguard-web.service.'
    printf '%s\n' 'Grant local API access explicitly by adding the appropriate account to netguard-admin.'
}

install_safehome 9>/run/safehome-install.lock
