//! GDI palettes and rectangle-in-region queries.
//!
//! FerNT renders in true colour, so palettes are logical objects with real
//! entries (CreatePalette, SelectPalette) and RealizePalette reports the
//! entries of the selected logical palette; the system palette is the
//! standard 256-entry colour table. RectInRegion tests the rectangle
//! against the software region's rectangles.
use super::*;

const LOGPALETTE_VERSION: u16 = 0x300;
const GDI_ERROR: u32 = u32::MAX;

fn system_palette() -> Vec<[u8; 4]> {
    const FIRST: [[u8; 4]; 10] = [
        [0, 0, 0, 0],
        [128, 0, 0, 0],
        [0, 128, 0, 0],
        [128, 128, 0, 0],
        [0, 0, 128, 0],
        [128, 0, 128, 0],
        [0, 128, 128, 0],
        [192, 192, 192, 0],
        [128, 128, 128, 0],
        [255, 0, 0, 0],
    ];
    const LAST: [[u8; 4]; 10] = [
        [0, 255, 0, 0],
        [255, 255, 0, 0],
        [0, 0, 255, 0],
        [255, 0, 255, 0],
        [0, 255, 255, 0],
        [255, 255, 255, 0],
        [0, 0, 0, 0],
        [128, 128, 128, 0],
        [192, 192, 192, 0],
        [255, 255, 255, 0],
    ];
    let mut pal = Vec::with_capacity(256);
    pal.extend_from_slice(&FIRST);
    for r in 0..6u8 {
        for g in 0..6u8 {
            for b in 0..6u8 {
                pal.push([r * 51, g * 51, b * 51, 0]);
            }
        }
    }
    // Fill the remaining middle entries up to the fixed last ten.
    while pal.len() < 246 {
        let v = ((pal.len() - 10) * 255 / 235) as u8;
        pal.push([v, v, v, 0]);
    }
    pal.extend_from_slice(&LAST);
    pal
}

/// CreatePalette: a logical palette holding a copy of the caller's entries.
extern "win64" fn CreatePalette(logpal: *const u8) -> u64 {
    if logpal.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let p = logpal as u64;
    // SAFETY: the caller's LOGPALETTE header.
    let version: u16 = unsafe { teb::get(p, 0) };
    let count: u16 = unsafe { teb::get(p, 2) };
    if version != LOGPALETTE_VERSION || count == 0 || count > 4096 {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let mut entries = Vec::with_capacity(count as usize);
    for i in 0..count as u64 {
        // SAFETY: the caller's count PALETTEENTRY entries after the header.
        let at = p + 4 + i * 4;
        let e: [u8; 4] = unsafe { teb::get(at, 0) };
        entries.push(e);
    }
    with(|g| {
        let h = g.handle();
        g.palettes.insert(h, entries);
        h
    })
}

/// GetSystemPaletteEntries: copies entries of the 256-entry system palette.
extern "win64" fn GetSystemPaletteEntries(hdc: u64, start: u32, count: u32, entries: *mut u8) -> u32 {
    if !with(|g| g.dcs.contains_key(&hdc)) {
        return 0;
    }
    if entries.is_null() {
        return 256;
    }
    if count == 0 || start >= 256 {
        return 0;
    }
    let pal = system_palette();
    let n = count.min(256 - start) as usize;
    // SAFETY: the caller's array has room for count PALETTEENTRY values.
    unsafe {
        core::ptr::copy_nonoverlapping(pal.as_ptr().add(start as usize) as *const u8, entries, n * 4);
    }
    n as u32
}

/// RealizePalette: reports how many entries of the selected logical palette
/// map into the system palette. FerNT's display is true colour, so no
/// colors change; an invalid DC returns GDI_ERROR.
extern "win64" fn RealizePalette(hdc: u64) -> u32 {
    let r = with(|g| {
        let Some(d) = g.dcs.get(&hdc) else { return Err(()) };
        if d.palette != 0 {
            if let Some(p) = g.palettes.get(&d.palette) {
                return Ok(p.len() as u32);
            }
        }
        Ok(0u32)
    });
    r.unwrap_or(GDI_ERROR)
}

/// SelectPalette: selects a logical palette into a DC (NULL selects the
/// default system palette) and returns the previous palette handle.
extern "win64" fn SelectPalette(hdc: u64, hpal: u64, _force_bg: i32) -> u64 {
    if !with(|g| g.dcs.contains_key(&hdc)) {
        return fail(ERROR_INVALID_HANDLE, 0);
    }
    if hpal != 0 && !with(|g| g.palettes.contains_key(&hpal)) {
        return fail(ERROR_INVALID_HANDLE, 0);
    }
    with(|g| {
        let Some(d) = g.dcs.get_mut(&hdc) else { return 0 };
        let old = d.palette;
        d.palette = hpal;
        old
    })
}

/// RectInRegion: whether any part of the rectangle intersects the region.
extern "win64" fn RectInRegion(rgn: u64, rect: *const u8) -> i32 {
    if rect.is_null() {
        return FALSE;
    }
    let p = rect as u64;
    // SAFETY: the caller's RECT.
    let (left, top, right, bottom): (i32, i32, i32, i32) =
        unsafe { (teb::get(p, 0), teb::get(p, 4), teb::get(p, 8), teb::get(p, 12)) };
    if left >= right || top >= bottom {
        return FALSE;
    }
    let (l, t, r, b) = (left as i64, top as i64, right as i64, bottom as i64);
    with(|g| {
        let Some(region) = g.regions.get(&rgn) else { return FALSE };
        for rr in &region.0 {
            let rx = rr.x as i64;
            let ry = rr.y as i64;
            let rw = rr.w as i64;
            let rh = rr.h as i64;
            if rw > 0 && rh > 0 && l < rx + rw && r > rx && t < ry + rh && b > ry {
                return TRUE;
            }
        }
        FALSE
    })
}

pub(super) fn exports() -> Vec<(&'static str, u64)> {
    export_table![CreatePalette, GetSystemPaletteEntries, RealizePalette, SelectPalette, RectInRegion]
}
