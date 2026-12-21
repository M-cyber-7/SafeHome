use netguard_client_core::Result;
use serde::Serialize;
use std::net::Ipv4Addr;

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalSetup {
    pub can_connect: bool,
    pub interfaces: Vec<String>,
    pub show_on_start: bool,
}

fn valid_interface(name: &str) -> bool {
    let mut bytes = name.bytes();
    !matches!(name, "auto" | "lo")
        && name.len() <= 64
        && bytes
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_')
        && bytes.all(|c| c.is_ascii_alphanumeric() || b"_.:-".contains(&c))
}

fn validate_scope(interface: &str, subnet: &str, authorized: bool) -> Result<()> {
    if !authorized {
        return Err("Confirm that you are authorized to monitor this network");
    }
    if !valid_interface(interface) {
        return Err("Select a local network interface");
    }
    let (address, prefix) = subnet
        .split_once('/')
        .ok_or("Enter an IPv4 subnet in CIDR notation")?;
    let address = address
        .parse::<Ipv4Addr>()
        .map_err(|_| "Enter a valid IPv4 network address")?;
    let prefix = prefix
        .parse::<u8>()
        .map_err(|_| "Enter a valid IPv4 prefix length")?;
    if !(22..=32).contains(&prefix) || u32::from(address).trailing_zeros() < 32 - u32::from(prefix)
    {
        return Err("Enter an aligned IPv4 subnet of at most 1024 addresses");
    }
    Ok(())
}

pub fn configure(interface: &str, subnet: &str, authorized: bool) -> Result<()> {
    validate_scope(interface, subnet, authorized)?;
    #[cfg(target_os = "linux")]
    return linux::configure(interface, subnet);
    #[cfg(not(target_os = "linux"))]
    Err("Local scanner setup is available on Linux")
}

#[cfg(target_os = "linux")]
pub use linux::{options, read_installed_token};

#[cfg(not(target_os = "linux"))]
pub fn options(_: bool) -> LocalSetup {
    LocalSetup::default()
}

#[cfg(not(target_os = "linux"))]
pub fn read_installed_token() -> Result<String> {
    Err("Local token import is available on Linux")
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{valid_interface, LocalSetup};
    use netguard_client_core::{validate_token, Result};
    use std::{
        fs::{self, OpenOptions},
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
        path::Path,
        process::{Command, Stdio},
    };

    const TOKEN_FILE: &str = "/var/lib/netguard-credentials/api-token";
    const PKEXEC: &str = "/usr/bin/pkexec";
    const HELPERS: [&str; 2] = [
        "/usr/libexec/safehome-configure",
        "/usr/local/libexec/safehome-configure",
    ];

    fn helper() -> Option<&'static str> {
        HELPERS.into_iter().find(|path| Path::new(path).is_file())
    }

    pub fn options(first_use: bool) -> LocalSetup {
        let installed = helper().is_some();
        let scanner_enabled =
            Path::new("/etc/systemd/system/multi-user.target.wants/netguard.service")
                .symlink_metadata()
                .is_ok();
        let mut interfaces = Vec::new();
        if installed && !scanner_enabled {
            if let Ok(entries) = fs::read_dir("/sys/class/net") {
                interfaces.extend(entries.flatten().filter_map(|entry| {
                    let name = entry.file_name().into_string().ok()?;
                    valid_interface(&name).then_some(name)
                }));
                interfaces.sort_unstable();
            }
        }
        LocalSetup {
            can_connect: installed || Path::new(TOKEN_FILE).is_file(),
            show_on_start: first_use && !interfaces.is_empty(),
            interfaces,
        }
    }

    pub fn configure(interface: &str, subnet: &str) -> Result<()> {
        let helper = helper().ok_or("Local scanner setup helper is missing")?;
        let status = Command::new(PKEXEC)
            .args([
                "--disable-internal-agent",
                helper,
                interface,
                subnet,
                "--authorized",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| "Cannot request administrator authorization through polkit")?;
        match status.code() {
            Some(0) => Ok(()),
            Some(2) => Err(
                "Check that this private subnet is directly connected to the selected interface",
            ),
            Some(3) => {
                Err("A scanner configuration already exists. Ask an administrator to review it")
            }
            Some(4) => Err("Scope saved. Check netguard.service before retrying"),
            Some(126 | 127) => Err("Administrator authorization was declined or unavailable"),
            _ => Err("Could not configure local monitoring"),
        }
    }

    fn read_token(path: &Path) -> Result<String> {
        let directory = path
            .parent()
            .and_then(|parent| parent.symlink_metadata().ok())
            .filter(|metadata| metadata.is_dir() && metadata.mode() & 0o7777 == 0o2750)
            .ok_or("Local token directory is unavailable. Check netguard-admin membership")?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| {
                "Cannot read local token. Check netguard-admin membership and sign in again"
            })?;
        let metadata = file
            .metadata()
            .map_err(|_| "Cannot inspect local token permissions")?;
        if !metadata.is_file()
            || metadata.mode() & 0o7777 != 0o640
            || metadata.uid() != directory.uid()
            || metadata.gid() != directory.gid()
        {
            return Err("Local token has unexpected ownership or permissions");
        }
        let mut token = String::new();
        file.take(4098)
            .read_to_string(&mut token)
            .map_err(|_| "Cannot read local token")?;
        if token.ends_with('\n') {
            token.pop();
        }
        if token.len() < 32 {
            return Err("Local token must contain at least 32 characters");
        }
        validate_token(&token)?;
        Ok(token)
    }

    pub fn read_installed_token() -> Result<String> {
        read_token(Path::new(TOKEN_FILE))
    }

    #[cfg(test)]
    #[test]
    fn reads_only_the_restricted_regular_token_file() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let directory = tempfile::tempdir().expect("temporary credentials directory");
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o2750)).unwrap();
        let path = directory.path().join("api-token");
        let token = "local-test-token-longer-than-thirty-two-characters";
        fs::write(&path, format!("{token}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(read_token(&path), Ok(token.into()));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_token(&path).is_err());
        let link = directory.path().join("link");
        symlink(path, &link).unwrap();
        assert!(read_token(&link).is_err());
    }
}

#[cfg(test)]
#[test]
fn setup_requires_explicit_authorization_and_bounded_scope() {
    assert!(validate_scope("eth0", "192.168.4.0/24", false).is_err());
    assert!(validate_scope("eth0", "192.168.4.0/24", true).is_ok());
    for (interface, subnet) in [
        ("--user=root", "192.168.4.0/24"),
        ("eth0", "192.168.4.1/24"),
        ("eth0", "192.168.4.0/16"),
        ("eth0", "::/24"),
    ] {
        assert!(validate_scope(interface, subnet, true).is_err());
    }
}
