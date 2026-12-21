{ lib
, stdenv
, python312
, fetchurl
, makeWrapper
, autoPatchelfHook
, iproute2
, nmap
}:

let
  project = (builtins.fromTOML (builtins.readFile ../pyproject.toml)).project;
  lock = lib.importJSON ./python-wheels.json;
  pinned = lib.filter (line: line != "" && !lib.hasSuffix '' ; sys_platform == "win32"'' line)
    (lib.splitString "\n" (builtins.readFile ../requirements.txt));
  lockedRequirements = lib.mapAttrsToList (name: entry: "${name}==${entry.version}") lock;
  missing = lib.subtractLists lockedRequirements (pinned ++ project.dependencies ++ project.optional-dependencies.web);
  wheels = lib.mapAttrsToList (_: entry:
    let
      wheel = entry.wheel or entry.wheels.${stdenv.hostPlatform.system};
    in fetchurl {
      inherit (wheel) url sha256;
      name = baseNameOf wheel.url;
    }
  ) lock;
  buildPython = python312.withPackages (ps: [ ps.pip ps.setuptools ps.wheel ]);
  source = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [ ../pyproject.toml ../main.py ../README.md ../LICENSE ../src ];
  };
in
assert lib.assertMsg (missing == [ ]) "SafeHome wheel lock is missing these pins: ${lib.concatStringsSep ", " missing}";
stdenv.mkDerivation {
  pname = project.name;
  inherit (project) version;
  src = source;

  nativeBuildInputs = [ buildPython autoPatchelfHook makeWrapper ];
  buildInputs = [ stdenv.cc.cc.lib ];

  buildPhase = ''
    runHook preBuild
    mkdir wheelhouse
    ${lib.concatMapStringsSep "\n" (wheel: ''ln -s ${wheel} wheelhouse/${wheel.name}'') wheels}
    python -m pip --isolated wheel --no-index --no-deps --no-build-isolation \
      --wheel-dir wheelhouse .
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    # Resolve metadata offline, using only the exact, hash-verified wheels above.
    python -m pip --isolated install --no-index --find-links wheelhouse \
      --ignore-installed --no-compile --target "$out/lib/netguard" \
      './wheelhouse/netguard_lan-${project.version}-py3-none-any.whl[web]' \
      ${lib.escapeShellArgs lockedRequirements}
    install -Dm644 main.py "$out/libexec/netguard.py"
    makeWrapper ${python312}/bin/python "$out/bin/netguard" \
      --set PYTHONPATH "$out/lib/netguard" \
      --prefix PATH : ${lib.makeBinPath [ iproute2 nmap ]} \
      --add-flags "-s -P $out/libexec/netguard.py"
    makeWrapper ${python312}/bin/python "$out/bin/netguard-init-token" \
      --set PYTHONPATH "$out/lib/netguard" \
      --add-flags '-s -P -m netguard.web.token'
    makeWrapper ${python312}/bin/python "$out/bin/safehome-configure" \
      --set PYTHONPATH "$out/lib/netguard" \
      --prefix PATH : ${lib.makeBinPath [ iproute2 ]} \
      --add-flags '-s -P -m netguard.local_setup'
    runHook postInstall
  '';

  meta = {
    description = project.description;
    license = lib.licenses.gpl2Plus;
    mainProgram = "netguard";
    platforms = [ "x86_64-linux" "aarch64-linux" ];
  };
}
