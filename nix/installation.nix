{ runCommand, bash, nix, safehome, netguard }:

runCommand "safehome-linux-installation" { } ''
  profile=/nix/var/nix/profiles/safehome
  mkdir -p "$out"/{bin,lib/systemd/system,share/applications}
  ln -s ${safehome}/bin/safehome "$out/bin/safehome"
  ln -s ${netguard}/bin/netguard "$out/bin/netguard"
  ln -s ${netguard}/bin/netguard-init-token "$out/bin/netguard-init-token"
  ln -s ${safehome}/share/icons "$out/share/icons"
  install -Dm644 ${../config.example.yaml} "$out/share/netguard/config.example.yaml"
  printf '%s\n' \
    'web: {host: 127.0.0.1, port: 8080}' \
    'logging: {file: /var/lib/netguard/netguard-web.log}' > "$out/share/netguard/web.yaml"

  sed "s|^Exec=safehome$|Exec=$profile/bin/safehome|" \
    ${safehome}/share/applications/com.safehome.netguard.desktop \
    > "$out/share/applications/com.safehome.netguard.desktop"

  {
    echo '# Managed by the SafeHome Nix installer'
    sed -e '/^ConfigurationDirectory/d' \
        -e 's|^EnvironmentFile=|EnvironmentFile=-|' \
        -e "s|/opt/netguard/venv/bin/netguard|$profile/bin/netguard|" \
        -e 's| run$| run --require-authorized-scope|' \
        ${../systemd/netguard.service}
  } > "$out/lib/systemd/system/netguard.service"

  {
    echo '# Managed by the SafeHome Nix installer'
    sed -e '/^ConfigurationDirectory/d' \
        -e '/^EnvironmentFile=/d' \
        -e 's|^Type=simple$|Type=exec|' \
        -e "s|/opt/netguard/venv/bin/netguard|$profile/bin/netguard|" \
        -e '/^ExecStart=/i ReadWritePaths=/var/lib/netguard-credentials' \
        -e "/^ExecStart=/i ExecStartPre=$profile/bin/netguard-init-token /var/lib/netguard-credentials/api-token" \
        -e 's| web$| web --token-file /var/lib/netguard-credentials/api-token|' \
        ${../systemd/netguard-web.service}
  } > "$out/lib/systemd/system/netguard-web.service"

  substitute ${./install.sh} "$out/bin/safehome-install" \
    --replace-fail '@bash@' '${bash}/bin/bash' \
    --replace-fail '@nixEnv@' '${nix}/bin/nix-env'
  chmod 0755 "$out/bin/safehome-install"
  ${bash}/bin/bash -n "$out/bin/safehome-install"
''
