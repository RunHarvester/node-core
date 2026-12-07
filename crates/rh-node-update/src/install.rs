//! Replacing the running build without admin rights, then starting the new one.

use std::{
    convert::Infallible,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use crate::{
    error::{Result, UpdateError},
    macos,
    platform::{APPIMAGE_VARIABLE, Platform},
};

/// Silent switch of the NSIS installer built from packaging/windows/installer.nsi. Another installer type (MSI,
/// Inno Setup) needs a different switch, so the Windows artifact must stay an NSIS `RequestExecutionLevel user` build.
pub const WINDOWS_SILENT_INSTALL_FLAG: &str = "/S";

/// Our installer script starts the desktop app after a silent install when it sees this switch.
pub const WINDOWS_RELAUNCH_FLAG: &str = "/RELAUNCH";

const REPLACEMENT_SUFFIX: &str = ".new";
#[cfg(all(unix, not(target_os = "macos")))]
const DELETED_EXE_SUFFIX: &str = " (deleted)";

#[cfg(unix)]
const EXECUTABLE_MODE: u32 = 0o755;

#[cfg(windows)]
const DETACHED_PROCESS: u32 = 0x0000_0008;
#[cfg(windows)]
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

/// Installs a verified download. On Windows this only starts the installer: the caller must exit promptly (see
/// [`restart`]) so the installer can overwrite the files. Elsewhere the files are replaced before this returns; on
/// macOS the bundle may be refused with [`UpdateError::Blocked`].
pub fn install(download: &Path, platform: Platform, relaunch_desktop_app: bool) -> Result<()> {
    match platform {
        Platform::Windows | Platform::WindowsArm64 => start_windows_installer(download, relaunch_desktop_app),
        Platform::LinuxAppImage => {
            let appimage =
                std::env::var_os(APPIMAGE_VARIABLE).ok_or(UpdateError::Unsupported("not running from an AppImage"))?;

            replace_file_atomically(download, Path::new(&appimage))
        }
        Platform::LinuxCli
        | Platform::LinuxCliAarch64
        | Platform::LinuxMinCli
        | Platform::LinuxCliArmv7Hf
        | Platform::LinuxCliArmv6Hf
        | Platform::LinuxCliMips
        | Platform::LinuxCliMipsel => Ok(self_replace::self_replace(download)?),
        Platform::MacOsUniversal => macos::install_bundle(download, &running_bundle()?),
        Platform::Esp32S3TDisplay => Err(UpdateError::Unsupported("the board installs its own updates")),
    }
}

/// Removes what an interrupted macOS bundle swap left next to the app; other platforms have nothing to clean.
/// Call at start, before the first update check.
pub fn cleanup_stale_install(platform: Platform) -> Result<()> {
    if platform == Platform::MacOsUniversal {
        macos::remove_leftovers(&running_bundle()?)?;
    }

    Ok(())
}

/// Starts the freshly installed build with the same arguments. Unix re-execs in place (an AppImage re-execs
/// `$APPIMAGE`); macOS opens a new instance of the bundle and exits; Windows exits so the running installer can
/// finish and relaunch.
pub fn restart() -> Result<Infallible> {
    #[cfg(target_os = "macos")]
    {
        macos::open_new_instance(&running_bundle()?)?;
        std::process::exit(0)
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::os::unix::process::CommandExt;

        let program = std::env::var_os(APPIMAGE_VARIABLE)
            .map(PathBuf::from)
            .map_or_else(current_executable, Ok)?;

        Err(Command::new(program).args(std::env::args_os().skip(1)).exec().into())
    }

    #[cfg(not(unix))]
    std::process::exit(0)
}

/// Writes a sibling file, flushes it to disk and renames it over `target`, so a crash leaves either build intact.
pub fn replace_file_atomically(source: &Path, target: &Path) -> Result<()> {
    let mut staged = target.as_os_str().to_owned();

    staged.push(REPLACEMENT_SUFFIX);

    let staged = PathBuf::from(staged);
    let result = (|| {
        fs::copy(source, &staged)?;
        set_executable(&staged)?;
        fs::OpenOptions::new().write(true).open(&staged)?.sync_all()?;
        fs::rename(&staged, target)?;
        sync_parent(target)
    })();

    if result.is_err() {
        let _ = fs::remove_file(&staged);
    }

    Ok(result?)
}

fn running_bundle() -> Result<PathBuf> {
    macos::bundle_root(&std::env::current_exe()?).ok_or(UpdateError::Unsupported("not running from an .app bundle"))
}

#[cfg(all(unix, not(target_os = "macos")))]
/// After `self_replace` Linux reports the old inode as `/path/rh-node (deleted)`; the path itself is the new build.
fn current_executable() -> std::io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let text = exe.to_string_lossy();

    Ok(text
        .strip_suffix(DELETED_EXE_SUFFIX)
        .map_or_else(|| exe.clone(), PathBuf::from))
}

fn start_windows_installer(installer: &Path, relaunch_desktop_app: bool) -> Result<()> {
    let mut command = Command::new(installer);

    command.arg(WINDOWS_SILENT_INSTALL_FLAG);

    if relaunch_desktop_app {
        command.arg(WINDOWS_RELAUNCH_FLAG);
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;

        command.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }

    command.spawn()?;

    Ok(())
}

#[cfg(unix)]
fn set_executable(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(EXECUTABLE_MODE))
}

#[cfg(not(unix))]
fn set_executable(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn sync_parent(path: &Path) -> std::io::Result<()> {
    match path.parent() {
        Some(parent) => fs::File::open(parent)?.sync_all(),
        None => Ok(()),
    }
}

#[cfg(not(unix))]
fn sync_parent(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::temp_dir;

    #[test]
    fn replaces_the_target_and_leaves_no_staging_file() {
        let dir = temp_dir("replace");
        let source = dir.join("download");
        let target = dir.join("RunHarvester_Node.AppImage");

        fs::write(&source, b"new").unwrap();
        fs::write(&target, b"old").unwrap();

        replace_file_atomically(&source, &target).unwrap();

        assert_eq!(fs::read(&target).unwrap(), b"new");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            assert_eq!(
                fs::metadata(&target).unwrap().permissions().mode() & 0o777,
                EXECUTABLE_MODE
            );
        }
    }

    #[test]
    fn failed_replacement_keeps_the_old_build() {
        let dir = temp_dir("replace-fail");
        let target = dir.join("RunHarvester_Node.AppImage");

        fs::write(&target, b"old").unwrap();

        assert!(replace_file_atomically(&dir.join("missing"), &target).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"old");
    }
}
