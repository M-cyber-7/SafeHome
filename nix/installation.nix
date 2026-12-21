{ runCommand, bash, nix, safehome, netguard }:

runCommand "safehome-linux-installation" { } ''
  profile=/nix/var/nix/profiles/safehome
  mkdir -p "$out"/{bin,lib/systemd/system,share/applications}
  ln -s ${safehome}/bin/safehome "$out/bin/safehome"
  ln -s ${netguard}/bin/netguard "$out/bin/netguard"
  ln -s ${netguard}/bin/netguard-init-token "$out/bin/netguard-init-token"
  ln -s ${netguard}/bin/safehome-configure "$out/bin/safehome-configure"
  ln -s ${safehome}/share/icons "$out/share/icons"
  install -Dm644 ${../config.example.yaml} "$out/share/netguard/config.example.yaml"
  install -m644 ${../systemd/web-default.yaml} "$out/share/netguard/web.yaml"
  install -Dm755 ${../systemd/provision.sh} "$out/libexec/safehome-provision"

  sed "s|^Exec=safehome$|Exec=$profile/bin/safehome|" \
    ${safehome}/share/applications/com.safehome.netguard.desktop \
    > "$out/share/applications/com.safehome.netguard.desktop"

  ${bash}/bin/bash ${../systemd/render-units.sh} ${../systemd} "$out/lib/systemd/system" "$profile/bin"

  substitute ${./install.sh} "$out/bin/safehome-install" \
    --replace-fail '@bash@' '${bash}/bin/bash' \
    --replace-fail '@nixEnv@' '${nix}/bin/nix-env'
  chmod 0755 "$out/bin/safehome-install"
  ${bash}/bin/bash -n "$out/bin/safehome-install"
''
