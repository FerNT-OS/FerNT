// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! IDWriteTextAnalyzer: script and bidi analysis of LTR text, line-break
//! classification, and glyph mapping/placement with one glyph per Unicode
//! scalar from the face's cmap and its horizontal advances (no shaping
//! features or ligatures).

use super::*;

struct AnalyzerData;

static ANALYZER_VT: Slots<10> = Slots([
    qi as *const (),
    add_ref as _,
    release::<AnalyzerData> as _,
    AnAnalyzeScript as _,
    AnAnalyzeBidi as _,
    AnAnalyzeNumberSubstitution as _,
    AnAnalyzeLineBreakpoints as _,
    AnGetGlyphs as _,
    AnGetGlyphPlacements as _,
    AnGetGdiCompatibleGlyphPlacements as _,
]);
static ANALYZER_IIDS: [Guid; 1] = [iids::TEXT_ANALYZER];

pub(super) extern "win64" fn FactoryCreateTextAnalyzer(_this: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    put(out, new(&ANALYZER_VT, "IDWriteTextAnalyzer", &ANALYZER_IIDS, AnalyzerData));
    S_OK
}

fn call_sink_script(sink: u64, pos: u32, len: u32) -> u32 {
    let data = [0u8; 8];
    let func = unsafe { *(*(sink as *const *const u64)).add(3) };
    // SAFETY: IDWriteTextAnalysisSink::SetScriptAnalysis.
    unsafe {
        let f: extern "win64" fn(u64, u32, u32, *const u8) -> u32 = core::mem::transmute(func);
        f(sink, pos, len, data.as_ptr())
    }
}

extern "win64" fn AnAnalyzeScript(_this: u64, source: u64, pos: u32, len: u32, sink: u64) -> u32 {
    if source == 0 || sink == 0 {
        return E_INVALIDARG;
    }
    if len == 0 {
        return S_OK;
    }
    call_sink_script(sink, pos, len)
}

extern "win64" fn AnAnalyzeBidi(_this: u64, source: u64, pos: u32, len: u32, sink: u64) -> u32 {
    if source == 0 || sink == 0 {
        return E_INVALIDARG;
    }
    if len == 0 {
        return S_OK;
    }
    // Reading direction of the paragraph: left-to-right (0) or right-to-left (1).
    let func = unsafe { *(*(source as *const *const u64)).add(5) };
    // SAFETY: IDWriteTextAnalysisSource::GetParagraphReadingDirection.
    let dir = unsafe {
        let f: extern "win64" fn(u64) -> u32 = core::mem::transmute(func);
        f(source)
    };
    let level = if dir == 1 { 1u8 } else { 0u8 };
    let set = unsafe { *(*(sink as *const *const u64)).add(5) };
    // SAFETY: IDWriteTextAnalysisSink::SetBidiLevel.
    unsafe {
        let f: extern "win64" fn(u64, u32, u32, u8, u8) -> u32 = core::mem::transmute(set);
        f(sink, pos, len, level, level)
    }
}

extern "win64" fn AnAnalyzeNumberSubstitution(_this: u64, source: u64, pos: u32, len: u32, sink: u64) -> u32 {
    if source == 0 || sink == 0 {
        return E_INVALIDARG;
    }
    if len == 0 {
        return S_OK;
    }
    let get = unsafe { *(*(source as *const *const u64)).add(7) };
    let mut sub = 0u64;
    let mut sub_len = len;
    // SAFETY: IDWriteTextAnalysisSource::GetNumberSubstitution.
    let hr = unsafe {
        let f: extern "win64" fn(u64, u32, *mut u32, *mut u64) -> u32 = core::mem::transmute(get);
        f(source, pos, &mut sub_len, &mut sub)
    };
    if hr != S_OK {
        return hr;
    }
    let set = unsafe { *(*(sink as *const *const u64)).add(6) };
    // SAFETY: IDWriteTextAnalysisSink::SetNumberSubstitution.
    unsafe {
        let f: extern "win64" fn(u64, u32, u32, u64) -> u32 = core::mem::transmute(set);
        f(sink, pos, sub_len, sub)
    }
}

extern "win64" fn AnAnalyzeLineBreakpoints(_this: u64, source: u64, pos: u32, len: u32, sink: u64) -> u32 {
    if source == 0 || sink == 0 {
        return E_INVALIDARG;
    }
    if len == 0 {
        return S_OK;
    }
    let text = match source_text(source, pos, len) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let mut bps = Vec::with_capacity(text.len());
    for i in 0..text.len() {
        let u = text[i];
        let cp = if (0xD800..=0xDBFF).contains(&u) && i + 1 < text.len() {
            let lo = text[i + 1] as u32;
            if (0xDC00..=0xDFFF).contains(&lo) {
                0x10000 + (((u as u32) - 0xD800) << 10) + (lo - 0xDC00)
            } else {
                0xFFFD
            }
        } else {
            u as u32
        };
        let newline = matches!(cp, 0x0A | 0x0D | 0x2028 | 0x2029);
        let space = matches!(cp, 0x20 | 0x09 | 0x00A0 | 0x3000);
        let hyphen = matches!(cp, 0x2D | 0x2010);
        let soft = cp == 0x00AD;
        let (before, after, is_ws, is_soft) = if newline {
            (3u8, 3u8, false, false) // MUST_BREAK
        } else if space {
            (1u8, 1u8, true, false) // CAN_BREAK, whitespace
        } else if hyphen || soft {
            (2u8, 1u8, false, soft) // MAY_NOT_BREAK before, CAN_BREAK after
        } else {
            (2u8, 2u8, false, false)
        };
        let bp = (before & 3) | ((after & 3) << 2) | ((is_ws as u8) << 4) | ((is_soft as u8) << 5);
        bps.push(bp);
    }
    let set = unsafe { *(*(sink as *const *const u64)).add(4) };
    // SAFETY: IDWriteTextAnalysisSink::SetLineBreakpoints.
    unsafe {
        let f: extern "win64" fn(u64, u32, u32, *const u8) -> u32 = core::mem::transmute(set);
        f(sink, pos, bps.len() as u32, bps.as_ptr())
    }
}

/// GetGlyphs: one glyph per Unicode scalar, cmap-mapped.
#[allow(clippy::too_many_arguments)]
extern "win64" fn AnGetGlyphs(
    _this: u64,
    text: *const u16,
    length: u32,
    face: u64,
    _is_sideways: u64,
    _is_rtl: u64,
    _analysis: u64,
    _locale: u64,
    _substitution: u64,
    _features: u64,
    _feature_len: u64,
    _feature_ranges: u64,
    max_glyph_count: u64,
    clustermap: u64,
    text_props: u64,
    glyph_indices: u64,
    glyph_props: u64,
    actual: u64,
) -> u32 {
    if (text.is_null() && length > 0) || actual == 0 || !is(face, &FACE_VT) {
        return E_INVALIDARG;
    }
    let max_glyphs = max_glyph_count as usize;
    let f = &face_of(face).face;
    let cmap = clustermap as *mut u16;
    let tprops = text_props as *mut u16;
    let gindices = glyph_indices as *mut u16;
    let gprops = glyph_props as *mut u16;
    // SAFETY: the caller's array of `length` UTF-16 units.
    let units = if length > 0 { unsafe { core::slice::from_raw_parts(text, length as usize) } } else { &[] };
    let mut glyph_count = 0usize;
    let mut i = 0usize;
    while i < units.len() {
        let u = units[i];
        let (cp, mut n) = if (0xD800..=0xDBFF).contains(&u) && i + 1 < units.len() {
            let lo = units[i + 1] as u32;
            if (0xDC00..=0xDFFF).contains(&lo) {
                (0x10000 + (((u as u32) - 0xD800) << 10) + (lo - 0xDC00), 2usize)
            } else {
                (0xFFFD, 1usize)
            }
        } else if (0xD800..=0xDFFF).contains(&u) {
            (0xFFFD, 1usize)
        } else {
            (u as u32, 1usize)
        };
        n = n.min(units.len() - i);
        if glyph_count >= max_glyphs {
            if actual != 0 {
                put(actual as *mut u32, glyph_count as u32);
            }
            return E_NOT_SUFFICIENT_BUFFER;
        }
        if !gindices.is_null() {
            // SAFETY: caller's glyph_indices of max_glyph_count.
            unsafe { *gindices.add(glyph_count) = f.glyph_index(cp) };
        }
        if !gprops.is_null() {
            // SAFETY: caller's glyph_props; isClusterStart is bit 4.
            unsafe { *gprops.add(glyph_count) = 1 << 4 };
        }
        for k in 0..n {
            if !cmap.is_null() {
                // SAFETY: caller's clustermap of `length` units.
                unsafe { *cmap.add(i + k) = glyph_count as u16 };
            }
            if !tprops.is_null() {
                // SAFETY: caller's text_props of `length` units.
                unsafe { *tprops.add(i + k) = 0 };
            }
        }
        glyph_count += 1;
        i += n;
    }
    if actual != 0 {
        put(actual as *mut u32, glyph_count as u32);
    }
    S_OK
}

#[allow(clippy::too_many_arguments)]
fn place_glyphs(
    face: u64,
    em_bits: u32,
    glyph_count: usize,
    glyph_indices: u64,
    glyph_advances: u64,
    glyph_offsets: u64,
) -> u32 {
    if !is(face, &FACE_VT) {
        return E_INVALIDARG;
    }
    if glyph_indices == 0 || glyph_advances == 0 {
        return E_INVALIDARG;
    }
    let f = &face_of(face).face;
    let em = f32::from_bits(em_bits);
    if !(em > 0.0 && em.is_finite()) {
        return E_INVALIDARG;
    }
    let upem = f.units_per_em as f32;
    let glyphs = glyph_indices as *const u16;
    let adv = glyph_advances as *mut f32;
    let offs = glyph_offsets as *mut [f32; 2];
    for i in 0..glyph_count {
        // SAFETY: the caller's arrays of glyph_count elements.
        unsafe {
            let g = *glyphs.add(i);
            *adv.add(i) = f.h_metrics(g).0 as f32 * em / upem;
            if !offs.is_null() {
                *offs.add(i) = [0.0, 0.0];
            }
        }
    }
    S_OK
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn AnGetGlyphPlacements(
    _this: u64,
    _text: u64,
    _clustermap: u64,
    _props: u64,
    _text_len: u64,
    glyph_indices: u64,
    _glyph_props: u64,
    glyph_count: u64,
    face: u64,
    em_bits: u64,
    _is_sideways: u64,
    _is_rtl: u64,
    _analysis: u64,
    _locale: u64,
    _features: u64,
    _feature_len: u64,
    _feature_ranges: u64,
    glyph_advances: u64,
    glyph_offsets: u64,
) -> u32 {
    place_glyphs(
        face,
        (em_bits & 0xffff_ffff) as u32,
        glyph_count as usize,
        glyph_indices,
        glyph_advances,
        glyph_offsets,
    )
}

#[allow(clippy::too_many_arguments)]
extern "win64" fn AnGetGdiCompatibleGlyphPlacements(
    _this: u64,
    _text: u64,
    _clustermap: u64,
    _props: u64,
    _text_len: u64,
    glyph_indices: u64,
    _glyph_props: u64,
    glyph_count: u64,
    face: u64,
    em_bits: u64,
    _ppd_bits: u64,
    _transform: u64,
    _use_gdi: u64,
    _is_sideways: u64,
    _is_rtl: u64,
    _analysis: u64,
    _locale: u64,
    _features: u64,
    _feature_len: u64,
    _feature_ranges: u64,
    glyph_advances: u64,
    glyph_offsets: u64,
) -> u32 {
    place_glyphs(
        face,
        (em_bits & 0xffff_ffff) as u32,
        glyph_count as usize,
        glyph_indices,
        glyph_advances,
        glyph_offsets,
    )
}
