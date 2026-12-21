{ lib
, buildNpmPackage
, importNpmLock
, nodejs_24
, rustPlatform
, pkg-config
, wrapGAppsHook3
, copyDesktopItems
, makeDesktopItem
, gtk3
, glib
, glib-networking
, webkitgtk_4_1
, libayatana-appindicator
, libx11
, librsvg
, dbus
, openssl
}:

let
  version = (lib.importJSON ../gui/package.json).version;
  # Include only files needed to build the renderer and native client. The
  # private owner README, release folder, DBs, venvs and build caches are not
  # derivation inputs.
  guiSource = lib.fileset.toSource {
    root = ../gui;
    fileset = lib.fileset.unions [
      ../gui/package.json
      ../gui/package-lock.json
      ../gui/index.html
      ../gui/svelte.config.js
      ../gui/tsconfig.json
      ../gui/vite.config.ts
      ../gui/src
      ../gui/core/Cargo.toml
      ../gui/core/Cargo.lock
      ../gui/core/src
      ../gui/src-tauri/Cargo.toml
      ../gui/src-tauri/Cargo.lock
      ../gui/src-tauri/build.rs
      ../gui/src-tauri/tauri.conf.json
      ../gui/src-tauri/capabilities
      ../gui/src-tauri/icons
      ../gui/src-tauri/src
    ];
  };

  frontend = buildNpmPackage {
    pname = "safehome-renderer";
    inherit version;
    src = guiSource;
    nodejs = nodejs_24;

    # Existing npm lockfile integrity hashes are used directly; no placeholder
    # fixed-output hash or unlocked dependency installation is needed.
    npmDeps = importNpmLock { npmRoot = ../gui; };
    npmConfigHook = importNpmLock.npmConfigHook;
    npmBuildScript = "build";

    doCheck = true;
    checkPhase = ''
      runHook preCheck
      npm run check
      npm test
      runHook postCheck
    '';

    installPhase = ''
      runHook preInstall
      mkdir -p "$out"
      cp -r dist/. "$out/"
      runHook postInstall
    '';
  };
in
rustPlatform.buildRustPackage {
  pname = "safehome";
  inherit version;
  src = guiSource;

  cargoRoot = "src-tauri";
  buildAndTestSubdir = "src-tauri";
  cargoLock.lockFile = ../gui/src-tauri/Cargo.lock;
  buildFeatures = [ "tauri/custom-protocol" ];

  nativeBuildInputs = [
    pkg-config
    wrapGAppsHook3
    copyDesktopItems
  ];
  buildInputs = [
    gtk3
    glib
    glib-networking
    webkitgtk_4_1
    libayatana-appindicator
    libx11
    librsvg
    dbus
    openssl
  ];

  # The renderer is built separately in a Nix derivation; Tauri embeds it.
  postPatch = ''
    cp -r ${frontend} dist
  '';

  doCheck = true;

  desktopItems = [
    (makeDesktopItem {
      name = "com.safehome.netguard";
      desktopName = "SafeHome";
      comment = "Monitor your local network";
      exec = "safehome";
      icon = "safehome";
      categories = [ "Network" "System" ];
      terminal = false;
    })
  ];

  postInstall = ''
    install -Dm644 ${guiSource}/src-tauri/icons/icon.png \
      "$out/share/icons/hicolor/512x512/apps/safehome.png"
    install -Dm644 ${../LICENSE} "$out/share/licenses/safehome/LICENSE"
    install -Dm644 ${../LICENSE-MIT} "$out/share/licenses/safehome/LICENSE-MIT"
    install -Dm644 ${../LICENSES.md} "$out/share/licenses/safehome/LICENSES.md"
    install -Dm644 ${../LICENSE-GPL-2.0} "$out/share/licenses/safehome/LICENSE-GPL-2.0"
    install -Dm644 ${../LICENSE-THIRD-PARTY-RENDERER} "$out/share/licenses/safehome/LICENSE-THIRD-PARTY-RENDERER"
  '';

  # Tauri's tray backend dynamically opens the AppIndicator library.
  preFixup = ''
    gappsWrapperArgs+=(--prefix LD_LIBRARY_PATH : ${lib.makeLibraryPath [ libayatana-appindicator libx11 ]})
  '';

  meta = {
    description = "SafeHome desktop client for the netguard monitoring daemon";
    license = lib.licenses.gpl3Only;
    mainProgram = "safehome";
    platforms = [ "x86_64-linux" "aarch64-linux" ];
  };
}
