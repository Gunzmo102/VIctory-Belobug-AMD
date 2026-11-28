//! Run-local directives for the main title image.

use std::path::{Path, PathBuf};

/// Choose the override if set, otherwise look beside the title executable.
fn directory(exe: &Path, override_dir: Option<std::ffi::OsString>) -> PathBuf {
    override_dir.map_or_else(
        || exe.parent().unwrap_or_else(|| Path::new(".")).join("shims"),
        PathBuf::from,
    )
}

#[derive(Debug, PartialEq, Eq)]
pub enum Directive {
    Patch(u32, Vec<u8>),
    StaticVram(u32, String),
    CpuOnly(u32, String),
}

fn hex_digits(word: &str) -> &str {
    word.strip_prefix("0x")
        .or_else(|| word.strip_prefix("0X"))
        .unwrap_or(word)
}

fn image_range(
    rva: u32,
    len: usize,
    size_of_image: usize,
) -> Result<std::ops::Range<usize>, &'static str> {
    let start = rva as usize;
    let end = start
        .checked_add(len)
        .filter(|&end| len != 0 && end <= size_of_image)
        .ok_or("range lies outside the mapped title image")?;
    Ok(start..end)
}

fn parse(line: &str) -> Result<Option<Directive>, &'static str> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return Ok(None);
    }
    let mut words = line.split_whitespace();
    let kind = words.next().unwrap_or_default();
    if !["patch", "static_vram", "cpu_only"]
        .iter()
        .any(|keyword| kind.eq_ignore_ascii_case(keyword))
    {
        return Err("unknown directive");
    }
    let rva = hex_digits(words.next().ok_or("missing RVA")?);
    if !rva.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected a hexadecimal RVA");
    }
    let rva = u32::from_str_radix(rva, 16).map_err(|_| "expected a 32-bit hexadecimal RVA")?;
    if kind.eq_ignore_ascii_case("patch") {
        let bytes: Result<Vec<_>, _> = words
            .map(|word| {
                let digits = hex_digits(word);
                if digits.len() != 2 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(
                        "expected two hexadecimal digits per byte, optionally prefixed by 0x",
                    );
                }
                u8::from_str_radix(digits, 16).map_err(|_| "invalid patch byte")
            })
            .collect();
        let bytes = bytes?;
        if bytes.is_empty() {
            return Err("missing patch bytes");
        }
        Ok(Some(Directive::Patch(rva, bytes)))
    } else {
        let name = words.next().ok_or("missing pool name")?;
        if words.next().is_some()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err("expected one pool identifier (letters, digits, underscores or hyphens)");
        }
        Ok(Some(if kind.eq_ignore_ascii_case("cpu_only") {
            Directive::CpuOnly(rva, name.to_owned())
        } else {
            Directive::StaticVram(rva, name.to_owned())
        }))
    }
}

fn applies(path: &Path, exe: &str) -> bool {
    let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
        return false;
    };
    if !ext.eq_ignore_ascii_case("shim") && !ext.eq_ignore_ascii_case("txt") {
        return false;
    }
    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
        return false;
    };
    let scoped = Path::new(stem)
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("exe"));
    !scoped || stem.eq_ignore_ascii_case(exe)
}

fn visit(dir: &Path, exe: &str, mut apply: impl FnMut(Directive) -> Result<(), String>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(error) => {
            tracing::warn!(directory = %dir.display(), %error, "cannot read shim directory");
            return;
        }
    };
    let mut files: Vec<PathBuf> = Vec::new();
    for entry in entries {
        match entry {
            Ok(entry) if applies(Path::new(&entry.file_name()), exe) && entry.path().is_file() => {
                files.push(entry.path())
            }
            Ok(_) => {}
            Err(error) => {
                tracing::warn!(directory = %dir.display(), %error, "cannot read shim directory entry")
            }
        }
    }
    files.sort_unstable_by(|a, b| a.file_name().cmp(&b.file_name()));
    let mut loaded = 0;
    let mut applied = 0;
    for file in files {
        let text = match std::fs::read_to_string(&file) {
            Ok(text) => text,
            Err(error) => {
                tracing::warn!(file = %file.display(), %error, "cannot read runtime shim");
                continue;
            }
        };
        let mut count = 0;
        for (index, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
            let result = match parse(line) {
                Ok(None) => continue,
                Ok(Some(directive)) => apply(directive),
                Err(error) => Err(error.into()),
            };
            match result {
                Ok(()) => count += 1,
                Err(error) => {
                    tracing::warn!(file = %file.display(), line = index + 1, %error, "runtime shim directive ignored")
                }
            }
        }
        tracing::info!(file = %file.display(), applied = count, "loaded runtime shim");
        loaded += 1;
        applied += count;
    }
    tracing::info!(directory = %dir.display(), loaded, applied, "runtime shims");
}

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{AllocatorHook, PoolKind, apply};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing_and_malformed_lines() {
        assert_eq!(parse("  # comment").unwrap(), None);
        assert_eq!(parse("\t ").unwrap(), None);
        assert_eq!(
            parse(" PaTcH 0X14a2B0\t90 Ff 00 ").unwrap(),
            Some(Directive::Patch(0x14a2b0, vec![0x90, 0xff, 0]))
        );
        assert_eq!(
            parse("STATIC_VRAM 1e1d4d6 gpu_readonly_pool").unwrap(),
            Some(Directive::StaticVram(0x1e1d4d6, "gpu_readonly_pool".into()))
        );
        for line in [
            "other 0 a",
            "patch",
            "patch +1 90",
            "patch 100000000 90",
            "patch 2",
            "patch 2 9",
            "patch 2 0x",
            "patch 2 0x9",
            "patch 2 0x900",
            "patch 2 0xGG",
            "patch 2 90 0XG1",
            "patch 2 +9",
            "patch 2 9z",
            "static_vram 1",
            "static_vram 1 a b",
            "static_vram 1 a/b",
        ] {
            assert!(parse(line).is_err(), "{line}");
        }
    }

    #[test]
    fn parses_single_and_multiple_patch_bytes() {
        assert_eq!(
            parse("patch 0xFE4E50 C3"),
            Ok(Some(Directive::Patch(0xfe4e50, vec![0xc3])))
        );
        assert_eq!(
            parse("PaTcH 0x14A2B0 90 90 90 90"),
            Ok(Some(Directive::Patch(0x14a2b0, vec![0x90; 4])))
        );
        assert_eq!(
            parse("patch 0x14A2B0 0x90 EB 0Xff"),
            Ok(Some(Directive::Patch(0x14a2b0, vec![0x90, 0xeb, 0xff])))
        );
    }

    #[test]
    fn image_ranges_are_nonempty_and_bounded() {
        assert_eq!(image_range(0, 1, 16), Ok(0..1));
        assert_eq!(image_range(15, 1, 16), Ok(15..16));
        assert!(image_range(16, 1, 16).is_err());
        assert!(image_range(17, 1, 16).is_err());
        assert!(image_range(15, 2, 16).is_err());
        assert!(image_range(0, 0, 16).is_err());
        assert!(image_range(1, usize::MAX, 16).is_err());
    }

    #[test]
    fn parses_cpu_only_pools() {
        assert_eq!(
            parse("  CpU_OnLy 0x14A2B0 scratch_pool "),
            Ok(Some(Directive::CpuOnly(0x14a2b0, "scratch_pool".into())))
        );
        for line in [
            "cpu_only nope scratch_pool",
            "cpu_only 1",
            "cpu_only 1 pool other",
        ] {
            assert!(parse(line).is_err(), "{line}");
        }
    }

    #[test]
    fn ordered_discovery_filters_executables_and_continues_after_errors() {
        let dir = tempfile::tempdir().unwrap();
        for (name, text) in [
            (
                "01_any.shim",
                "\u{feff}patch 1 0x90\npatch 1 0xGG\npatch 2 FF",
            ),
            ("02_any.TXT", "patch 3 AA"),
            ("other.exe.txt", "patch 4 AA"),
            ("Game_Scarlett_Master.EXE.SHIM", "static_vram A pool"),
            ("ignored.json", "patch 5 AA"),
        ] {
            std::fs::write(dir.path().join(name), text).unwrap();
        }
        let mut seen = Vec::new();
        visit(dir.path(), "game_scarlett_master.exe", |d| {
            seen.push(d);
            Ok(())
        });
        assert_eq!(
            seen,
            [
                Directive::Patch(1, vec![0x90]),
                Directive::Patch(2, vec![0xff]),
                Directive::Patch(3, vec![0xaa]),
                Directive::StaticVram(10, "pool".into())
            ]
        );
        visit(&dir.path().join("missing"), "game.exe", |_| {
            panic!("no files")
        });
    }

    #[test]
    fn discovery_uses_the_executable_directory_or_the_override() {
        let temp = tempfile::tempdir().unwrap();
        let title = temp.path().join("title");
        let runtime = temp.path().join("runtime");
        let exe = title.join("game.exe");
        std::fs::create_dir_all(title.join("shims")).unwrap();
        std::fs::create_dir_all(runtime.join("shims")).unwrap();
        std::fs::write(title.join("shims/title.shim"), "patch 1 11").unwrap();
        std::fs::write(runtime.join("shims/override.txt"), "patch 2 22").unwrap();

        let read = |directory: &Path| {
            let mut seen = Vec::new();
            visit(directory, "game.exe", |directive| {
                seen.push(directive);
                Ok(())
            });
            seen
        };
        assert_eq!(
            read(&directory(&exe, None)),
            [Directive::Patch(1, vec![0x11])]
        );
        assert_eq!(
            read(&directory(
                &exe,
                Some(runtime.join("shims").into_os_string())
            )),
            [Directive::Patch(2, vec![0x22])]
        );
        assert_eq!(directory(Path::new("game.exe"), None), Path::new("shims"));
        assert_eq!(
            directory(Path::new("games/title/game.exe"), None),
            Path::new("games/title/shims")
        );
        assert_eq!(
            directory(&exe, Some("relative/shims".into())),
            Path::new("relative/shims")
        );
        assert_eq!(directory(&exe, Some("".into())), Path::new(""));
    }
}
