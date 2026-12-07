//! Replacing the running `.app` bundle on macOS. Everything that decides or touches files is plain `std` so
//! it runs under test on any OS; only the `ditto` and `open` calls are `cfg(target_os = "macos")`.
//!
//! The swap: unpack the zip into `<bundle>.update` next to the bundle (same volume), rename the bundle to
//! `<bundle>.old`, rename the new bundle into place, delete `.old`. At every moment one complete bundle sits at
//! the bundle path, except between the two renames; [`remove_leftovers`] puts `.old` back if a crash left that gap.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use crate::error::{InstallBlock, Result, UpdateError};

const BUNDLE_EXTENSION: &str = "app";
const CONTENTS_DIR: &str = "Contents";
const EXECUTABLE_DIR: &str = "MacOS";
/// shortcut: every `/Volumes/...` path counts as a disk image, so an app on an external drive is refused too;
/// upgrade when that bites (it needs `statfs` or `diskutil`).
const MOUNTED_VOLUMES: &str = "/Volumes";
const TRANSLOCATION_DIR: &str = "AppTranslocation";
const OLD_SUFFIX: &str = ".old";
const STAGING_SUFFIX: &str = ".update";
const WRITE_PROBE: &str = ".rh-write-probe";

/// Where a bundle sits, as far as the path tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    Normal,
    /// Opened straight from a mounted `.dmg`.
    DiskImage,
    /// Gatekeeper's randomized read-only copy of a quarantined app that was never moved.
    Translocated,
}

/// `Foo.app` for `Foo.app/Contents/MacOS/foo`; `None` for any other executable (a development build).
pub fn bundle_root(executable: &Path) -> Option<PathBuf> {
    let executable_dir = executable.parent()?;
    let contents = executable_dir.parent()?;
    let bundle = contents.parent()?;

    (executable_dir.file_name()? == EXECUTABLE_DIR
        && contents.file_name()? == CONTENTS_DIR
        && bundle.extension()? == BUNDLE_EXTENSION)
        .then(|| bundle.to_path_buf())
}

pub fn placement(bundle: &Path) -> Placement {
    if bundle.components().any(|part| part.as_os_str() == TRANSLOCATION_DIR) {
        Placement::Translocated
    } else if bundle.starts_with(MOUNTED_VOLUMES) {
        Placement::DiskImage
    } else {
        Placement::Normal
    }
}

/// Whether the bundle may be replaced. `folder_writable` is the result of [`can_write_into`] for the folder that
/// holds the bundle, passed in so the decision stays testable.
pub fn check_installable(bundle: &Path, folder_writable: bool) -> Result<(), InstallBlock> {
    if placement(bundle) != Placement::Normal {
        return Err(InstallBlock::MoveToApplications);
    }

    if !folder_writable {
        return Err(InstallBlock::BundleNotWritable);
    }

    Ok(())
}

/// Creating a file is the only reliable test: mode bits, ACLs and read-only volumes all end up there.
pub fn can_write_into(folder: &Path) -> bool {
    let probe = folder.join(WRITE_PROBE);
    let created = fs::OpenOptions::new().write(true).create_new(true).open(&probe).is_ok();

    if created {
        let _ = fs::remove_file(&probe);
    }

    created
}

/// Cleans up after an interrupted or finished swap: restores `.old` if the bundle is missing, then removes `.old`
/// and the staging folder.
pub fn remove_leftovers(bundle: &Path) -> io::Result<()> {
    let old = sibling(bundle, OLD_SUFFIX);

    if !bundle.exists() && old.exists() {
        fs::rename(&old, bundle)?;
    }

    remove_dir_if_present(&old)?;
    remove_dir_if_present(&sibling(bundle, STAGING_SUFFIX))
}

/// `bundle` -> `bundle.old`, `replacement` -> `bundle`, drop `.old`. A failed second rename puts the old bundle back.
pub fn swap_bundle(bundle: &Path, replacement: &Path) -> io::Result<()> {
    let old = sibling(bundle, OLD_SUFFIX);

    remove_dir_if_present(&old)?;
    fs::rename(bundle, &old)?;

    if let Err(error) = fs::rename(replacement, bundle) {
        let _ = fs::rename(&old, bundle);

        return Err(error);
    }

    // The new bundle is in place; a `.old` that will not go is swept at the next start.
    let _ = fs::remove_dir_all(&old);

    Ok(())
}

/// Installs the zipped `.app` over `bundle`: refuses where [`check_installable`] does, otherwise unpacks and swaps.
pub fn install_bundle(archive: &Path, bundle: &Path) -> Result<()> {
    let folder = bundle
        .parent()
        .ok_or(UpdateError::Unsupported("the app bundle has no parent folder"))?;

    check_installable(bundle, can_write_into(folder)).map_err(UpdateError::Blocked)?;
    remove_leftovers(bundle)?;

    let staging = sibling(bundle, STAGING_SUFFIX);
    let result = (|| -> Result<()> {
        fs::create_dir(&staging)?;
        unpack(archive, &staging)?;
        swap_bundle(bundle, &unpacked_bundle(&staging)?)?;

        Ok(())
    })();

    let _ = fs::remove_dir_all(&staging);

    result
}

/// The `.app` that `ditto -c -k --keepParent` put at the top of the unpacked archive.
fn unpacked_bundle(staging: &Path) -> io::Result<PathBuf> {
    for entry in fs::read_dir(staging)? {
        let path = entry?.path();

        if path.extension().is_some_and(|extension| extension == BUNDLE_EXTENSION) {
            return Ok(path);
        }
    }

    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "the update archive holds no .app bundle",
    ))
}

fn sibling(bundle: &Path, suffix: &str) -> PathBuf {
    let mut name = bundle.as_os_str().to_owned();

    name.push(suffix);
    PathBuf::from(name)
}

fn remove_dir_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

#[cfg(target_os = "macos")]
fn unpack(archive: &Path, destination: &Path) -> Result<()> {
    let status = std::process::Command::new("ditto")
        .args(["-x", "-k"])
        .arg(archive)
        .arg(destination)
        .status()?;

    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("ditto exited with {status}")).into())
    }
}

#[cfg(not(target_os = "macos"))]
fn unpack(_archive: &Path, _destination: &Path) -> Result<()> {
    Err(UpdateError::Unsupported("only macOS unpacks an app bundle"))
}

/// Starts a second instance of the freshly installed bundle; the caller exits right after.
#[cfg(target_os = "macos")]
pub fn open_new_instance(bundle: &Path) -> io::Result<()> {
    std::process::Command::new("open").arg("-n").arg(bundle).spawn()?;

    Ok(())
}

#[cfg(all(test, feature = "client"))]
mod tests {
    use super::*;
    use crate::test_support::temp_dir;

    const EXECUTABLE: &str = "/Applications/RunHarvester Node.app/Contents/MacOS/rh-node-desktop";

    fn bundle_with(dir: &Path, name: &str, marker: &str) -> PathBuf {
        let bundle = dir.join(name);

        fs::create_dir_all(bundle.join("Contents")).unwrap();
        fs::write(bundle.join("Contents").join("marker"), marker).unwrap();

        bundle
    }

    fn marker(bundle: &Path) -> String {
        fs::read_to_string(bundle.join("Contents").join("marker")).unwrap()
    }

    #[test]
    fn bundle_root_is_found_only_for_an_executable_inside_an_app() {
        assert_eq!(
            bundle_root(Path::new(EXECUTABLE)),
            Some(PathBuf::from("/Applications/RunHarvester Node.app"))
        );
        assert_eq!(
            bundle_root(Path::new("/Users/dev/target/release/rh-node-desktop")),
            None
        );
        assert_eq!(
            bundle_root(Path::new("/Applications/Tool/Contents/MacOS/tool")),
            None,
            "the bundle folder must end in .app"
        );
        assert_eq!(bundle_root(Path::new("rh-node-desktop")), None);
    }

    #[test]
    fn disk_image_and_translocation_are_refused_with_a_move_hint() {
        let normal = Path::new("/Applications/RunHarvester Node.app");
        let image = Path::new("/Volumes/RunHarvester Node/RunHarvester Node.app");
        let translocated = Path::new("/private/var/folders/ab/xyz/AppTranslocation/6F1E-77/d/RunHarvester Node.app");

        assert_eq!(placement(normal), Placement::Normal);
        assert_eq!(placement(image), Placement::DiskImage);
        assert_eq!(placement(translocated), Placement::Translocated);

        assert_eq!(check_installable(normal, true), Ok(()));
        assert_eq!(check_installable(image, true), Err(InstallBlock::MoveToApplications));
        assert_eq!(
            check_installable(translocated, true),
            Err(InstallBlock::MoveToApplications)
        );
    }

    #[test]
    fn a_folder_that_refuses_writes_blocks_the_install() {
        let normal = Path::new("/Applications/RunHarvester Node.app");
        let dir = temp_dir("macos-probe");

        assert_eq!(check_installable(normal, false), Err(InstallBlock::BundleNotWritable));
        assert!(can_write_into(&dir));
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0, "the probe file must not stay");
        assert!(!can_write_into(&dir.join("missing")));
    }

    #[test]
    fn swap_puts_the_new_bundle_in_place_and_leaves_nothing_behind() {
        let dir = temp_dir("macos-swap");
        let bundle = bundle_with(&dir, "Node.app", "old");
        let replacement = bundle_with(&dir.join("Node.app.update"), "Node.app", "new");

        swap_bundle(&bundle, &replacement).unwrap();

        assert_eq!(marker(&bundle), "new");
        assert!(!dir.join("Node.app.old").exists());
        assert!(!replacement.exists());
    }

    #[test]
    fn a_failed_swap_keeps_the_old_bundle() {
        let dir = temp_dir("macos-swap-fail");
        let bundle = bundle_with(&dir, "Node.app", "old");

        assert!(swap_bundle(&bundle, &dir.join("missing.app")).is_err());

        assert_eq!(marker(&bundle), "old");
        assert!(!dir.join("Node.app.old").exists());
    }

    #[test]
    fn an_interrupted_swap_is_cleaned_up_at_start() {
        let dir = temp_dir("macos-leftovers");
        let bundle = dir.join("Node.app");

        // Crash after the bundle moved aside and before the new one arrived: the old build comes back.
        bundle_with(&dir, "Node.app.old", "old");
        fs::create_dir(dir.join("Node.app.update")).unwrap();

        remove_leftovers(&bundle).unwrap();

        assert_eq!(marker(&bundle), "old");
        assert!(!dir.join("Node.app.old").exists());
        assert!(!dir.join("Node.app.update").exists());

        // Crash after the new bundle arrived and before `.old` was deleted: the new build stays.
        fs::remove_dir_all(&bundle).unwrap();
        bundle_with(&dir, "Node.app", "new");
        bundle_with(&dir, "Node.app.old", "old");

        remove_leftovers(&bundle).unwrap();

        assert_eq!(marker(&bundle), "new");
        assert!(!dir.join("Node.app.old").exists());
    }

    #[test]
    fn the_unpacked_bundle_is_the_app_at_the_top_of_the_archive() {
        let dir = temp_dir("macos-unpacked");

        assert!(unpacked_bundle(&dir).is_err());

        fs::write(dir.join("__MACOSX"), b"").unwrap();
        let app = bundle_with(&dir, "RunHarvester Node.app", "new");

        assert_eq!(unpacked_bundle(&dir).unwrap(), app);
    }
}
