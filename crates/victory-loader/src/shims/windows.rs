use std::path::Path;

use windows_sys::Win32::System::Diagnostics::Debug::{FlushInstructionCache, ReadProcessMemory};
use windows_sys::Win32::System::Memory::{PAGE_EXECUTE_READWRITE, VirtualProtect};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use super::Directive;
use crate::LoadedImage;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolKind {
    StaticVram,
    CpuOnly,
}

/// An already bound allocation import and a wrapper with the same ABI.
/// The callback registers the return PC of a verified call instruction.
pub struct AllocatorHook<'a> {
    pub import: &'a str,
    pub original: usize,
    pub wrapper: usize,
    pub register: fn(usize, PoolKind, String),
}

fn address(image: &LoadedImage, rva: u32, len: usize) -> Result<usize, String> {
    let rva = rva as usize;
    if len > (image.info().size_of_image as usize).saturating_sub(rva) || len == 0 {
        return Err("range lies outside the mapped title image".into());
    }
    image
        .base()
        .checked_add(rva)
        .ok_or_else(|| "address overflow".into())
}

fn read<const N: usize>(image: &LoadedImage, rva: u32) -> Result<[u8; N], String> {
    let at = address(image, rva, N)?;
    let mut value = [0; N];
    // SAFETY: value has room for N bytes; unreadable image pages fail the system call.
    let ok = unsafe {
        ReadProcessMemory(
            GetCurrentProcess(),
            at as _,
            value.as_mut_ptr().cast(),
            N,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(format!(
            "cannot read image at {rva:#x}: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(value)
}

/// Restore each page independently: a patch can span sections with
/// different protections. No bytes are changed until all pages are writable.
fn write(image: &LoadedImage, rva: u32, bytes: &[u8]) -> Result<(), String> {
    const PAGE: usize = 4096; // Native Windows x64 pages.
    let at = address(image, rva, bytes.len())?;
    let end = at.checked_add(bytes.len()).ok_or("address overflow")?;
    let mut pages = Vec::new();
    let mut result = Ok(());
    for page in (at & !(PAGE - 1)..end).step_by(PAGE) {
        let mut old = 0;
        // SAFETY: every page intersects the image range, and no title code is running.
        if unsafe { VirtualProtect(page as _, PAGE, PAGE_EXECUTE_READWRITE, &mut old) } == 0 {
            result = Err(format!(
                "cannot make page {page:#x} writable: {}",
                std::io::Error::last_os_error()
            ));
            break;
        }
        pages.push((page, old));
    }
    if result.is_ok() {
        // SAFETY: all destination pages have been made writable; bytes is separate.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), at as *mut u8, bytes.len()) };
        // SAFETY: flush only the pages just written, in this process.
        if unsafe { FlushInstructionCache(GetCurrentProcess(), at as _, bytes.len()) } == 0 {
            result = Err(format!(
                "bytes written, but instruction cache flush failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    for (page, old) in pages.into_iter().rev() {
        let mut ignored = 0;
        // SAFETY: restore this page's original protection, even if another operation failed.
        if unsafe { VirtualProtect(page as _, PAGE, old, &mut ignored) } == 0 {
            let error = format!(
                "could not restore protection of page {page:#x}: {}",
                std::io::Error::last_os_error()
            );
            result = Err(result
                .err()
                .map_or_else(|| error.clone(), |prior| format!("{prior}; {error}")));
        }
    }
    result
}

fn relative(rva: u32, len: u32, disp: [u8; 4]) -> Result<u32, String> {
    rva.checked_add(len)
        .and_then(|next| next.checked_add_signed(i32::from_le_bytes(disp)))
        .ok_or_else(|| "relative target is outside the image".into())
}

fn executable(image: &LoadedImage, rva: u32) -> bool {
    const EXECUTE: u32 = 0x2000_0000;
    image.info().sections.iter().any(|s| {
        s.characteristics & EXECUTE != 0
            && rva
                .checked_sub(s.rva)
                .is_some_and(|offset| offset < s.virtual_size.max(s.file_size))
    })
}

/// Recognize a memory-indirect call or a direct call to the usual PE import thunk.
/// The call instruction stays intact, including its return PC and ABI.
fn slot_at(image: &LoadedImage, site: u32) -> Result<(u32, u32), String> {
    if !executable(image, site) {
        return Err("allocation call site is outside executable sections".into());
    }
    match read::<1>(image, site)? {
        [0xe8] => {
            let [_, a, b, c, d] = read::<5>(image, site)?;
            let thunk = relative(site, 5, [a, b, c, d])?;
            if executable(image, thunk)
                && let [0xff, 0x25, a, b, c, d] = read::<6>(image, thunk)?
            {
                return Ok((relative(thunk, 6, [a, b, c, d])?, site + 5));
            }
        }
        [0xff] => {
            if let [0xff, 0x15, a, b, c, d] = read::<6>(image, site)? {
                return Ok((relative(site, 6, [a, b, c, d])?, site + 6));
            }
        }
        _ => {}
    }
    Err("expected an imported allocator call (FF 15 or E8 to an FF 25 thunk)".into())
}

fn install(
    image: &LoadedImage,
    site: u32,
    kind: PoolKind,
    pool: String,
    hooks: &[AllocatorHook<'_>],
) -> Result<(), String> {
    let (slot, after) = slot_at(image, site)?;
    let import = image
        .info()
        .imports
        .iter()
        .chain(&image.info().delay_imports)
        .flat_map(|m| &m.entries)
        .find_map(|e| match &e.symbol {
            victory_pe::ImportSymbol::Name { name, .. } if e.iat_slot_rva == slot => Some(name),
            _ => None,
        })
        .ok_or("call does not target an import table slot")?;
    let bound = usize::from_le_bytes(read::<8>(image, slot)?);
    let hook = hooks
        .iter()
        .find(|h| {
            h.import.eq_ignore_ascii_case(import) && (bound == h.original || bound == h.wrapper)
        })
        .ok_or_else(|| format!("{import} is not bound to a supported allocator"))?;
    if bound != hook.wrapper {
        write(image, slot, &hook.wrapper.to_le_bytes())?;
    }
    (hook.register)(image.base() + after as usize, kind, pool.clone());
    tracing::info!(rva = format_args!("{site:#x}"), %pool, %import, ?kind, "installed shim allocation site");
    Ok(())
}

/// Load and apply shims to the main image after binding its imports.
///
/// # Safety
/// No thread may run code in the image or use its imports until this returns.
/// The wrappers must match the original addresses' ABI and live for the run.
pub unsafe fn apply(image: &LoadedImage, exe: &Path, hooks: &[AllocatorHook<'_>]) {
    let dir = super::directory(exe, std::env::var_os("VICTORY_SHIMS_DIR"));
    let exe_name = exe.file_name().unwrap_or_default().to_string_lossy();
    super::visit(&dir, &exe_name, |directive| match directive {
        Directive::Patch(rva, bytes) => {
            write(image, rva, &bytes)?;
            tracing::info!(
                rva = format_args!("{rva:#x}"),
                bytes = bytes.len(),
                "applied runtime shim patch"
            );
            Ok(())
        }
        Directive::StaticVram(rva, pool) => install(image, rva, PoolKind::StaticVram, pool, hooks),
        Directive::CpuOnly(rva, pool) => install(image, rva, PoolKind::CpuOnly, pool, hooks),
    });
}
