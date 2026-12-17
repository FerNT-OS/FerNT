// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! IDWriteTextFormat, IDWriteTextLayout, IDWriteTypography and the ellipsis
//! trimming sign. Text is shaped one glyph per Unicode scalar (no ligatures
//! or kerning), laid out with the font's horizontal advances, wrapped at
//! spaces and hyphens when word wrapping asks for it, and trimmed with the
//! ellipsis sign when a no-wrap line overflows. Drawing reports glyph runs,
//! underlines, strikethroughs and inline objects to the caller's
//! IDWriteTextRenderer; nothing is rasterized here.

use super::*;

fn f32_at(p: *const u8, off: usize) -> f32 {
    // SAFETY: the caller's structure has a float at off.
    unsafe { core::ptr::read_unaligned(p.add(off) as *const f32) }
}

fn put_f32(p: *mut u8, off: usize, v: f32) {
    // SAFETY: the caller's structure has a float at off.
    unsafe { core::ptr::write_unaligned(p.add(off) as *mut f32, v) }
}

fn put_u32(p: *mut u8, off: usize, v: u32) {
    // SAFETY: the caller's structure has a u32 at off.
    unsafe { core::ptr::write_unaligned(p.add(off) as *mut u32, v) }
}

fn put_i32(p: *mut u8, off: usize, v: i32) {
    put_u32(p, off, v as u32);
}

fn read_u32_at(p: *const u8, off: usize) -> u32 {
    // SAFETY: the caller's structure has a u32 at off.
    unsafe { core::ptr::read_unaligned(p.add(off) as *const u32) }
}

fn range_parts(range: u64) -> (u32, u32) {
    ((range & 0xffff_ffff) as u32, (range >> 32) as u32)
}

fn wide_to_string(p: *const u16) -> Option<String> {
    // SAFETY: a NUL-terminated UTF-16 string.
    unsafe { path::wide_to_string(p) }
}

fn release_obj(p: u64) {
    if p != 0 {
        com_ref(p, 2);
    }
}

fn addref_obj(p: u64) {
    if p != 0 {
        com_ref(p, 1);
    }
}

fn data_mut<T>(this: u64) -> &'static mut T {
    // SAFETY: a Com<T> made by `new` whose vtable routed the call here.
    unsafe { &mut (*(this as *mut Com<T>)).data }
}

// ---- IDWriteTextFormat ----------------------------------------------------------------------

#[derive(Clone)]
struct BaseStyle {
    system: Arc<System>,
    family: Arc<String>,
    weight: u32,
    style: u32,
    stretch: u32,
    size: f32,
    locale: Arc<String>,
}

#[derive(Clone)]
struct FormatProps {
    alignment: u32,
    paragraph: u32,
    wrapping: u32,
    reading: u32,
    flow: u32,
    tab_stop: f32,
    trimming: (u32, u32, u32),
    trim_sign: u64,
    line_method: u32,
    line_spacing: f32,
    line_baseline: f32,
}

impl FormatProps {
    fn new(size: f32) -> FormatProps {
        FormatProps {
            alignment: 0,
            paragraph: 0,
            wrapping: 0,
            reading: 0,
            flow: 0,
            tab_stop: size * 8.0,
            trimming: (0, 0, 0),
            trim_sign: 0,
            line_method: 0,
            line_spacing: 0.0,
            line_baseline: 0.0,
        }
    }

    fn clone_owned(&self) -> FormatProps {
        let p = FormatProps { ..*self };
        addref_obj(p.trim_sign);
        p
    }
}

struct TextFormatData {
    base: BaseStyle,
    props: FormatProps,
}

impl Drop for TextFormatData {
    fn drop(&mut self) {
        release_obj(self.props.trim_sign);
    }
}

static TEXT_FORMAT_VT: Slots<28> = Slots([
    qi as *const (),
    add_ref as _,
    release::<TextFormatData> as _,
    FmtSetTextAlignment as _,
    FmtSetParagraphAlignment as _,
    FmtSetWordWrapping as _,
    FmtSetReadingDirection as _,
    FmtSetFlowDirection as _,
    FmtSetIncrementalTabStop as _,
    FmtSetTrimming as _,
    FmtSetLineSpacing as _,
    FmtGetTextAlignment as _,
    FmtGetParagraphAlignment as _,
    FmtGetWordWrapping as _,
    FmtGetReadingDirection as _,
    FmtGetFlowDirection as _,
    FmtGetIncrementalTabStop as _,
    FmtGetTrimming as _,
    FmtGetLineSpacing as _,
    FmtGetFontCollection as _,
    FmtGetFontFamilyNameLength as _,
    FmtGetFontFamilyName as _,
    FmtGetFontWeight as _,
    FmtGetFontStyle as _,
    FmtGetFontStretch as _,
    FmtGetFontSize as _,
    FmtGetLocaleNameLength as _,
    FmtGetLocaleName as _,
]);
static TEXT_FORMAT_IIDS: [Guid; 1] = [iids::TEXT_FORMAT];

fn base_style(
    family_name: *const u16,
    collection: u64,
    weight: u32,
    style: u32,
    stretch: u32,
    size_bits: u32,
    locale: *const u16,
) -> Result<BaseStyle, u32> {
    if family_name.is_null() || locale.is_null() {
        return Err(E_INVALIDARG);
    }
    if !(100..=950).contains(&weight) || style > 2 || !(1..=9).contains(&stretch) {
        return Err(E_INVALIDARG);
    }
    let size = f32::from_bits(size_bits);
    if !(size > 0.0 && size.is_finite()) {
        return Err(E_INVALIDARG);
    }
    let system = if is(collection, &COLLECTION_VT) { data::<Arc<System>>(collection).clone() } else { system() };
    let family = wide_to_string(family_name).ok_or(E_INVALIDARG)?;
    let locale = wide_to_string(locale).ok_or(E_INVALIDARG)?;
    let family = if family.is_empty() { String::from("Segoe UI") } else { family };
    Ok(BaseStyle { system, family: Arc::new(family), weight, style, stretch, size, locale: Arc::new(locale) })
}

/// IDWriteFactory::CreateTextFormat (family_name, collection, weight,
/// style, stretch, size, locale, out).
pub(super) extern "win64" fn FactoryCreateTextFormat(
    _this: u64,
    family_name: *const u16,
    collection: u64,
    weight: u32,
    style: u64,
    stretch: u64,
    size_bits: u64,
    locale: *const u16,
    out: *mut u64,
) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    put(out, 0);
    let base = match base_style(
        family_name,
        collection,
        weight,
        (style & 0xffff_ffff) as u32,
        (stretch & 0xffff_ffff) as u32,
        (size_bits & 0xffff_ffff) as u32,
        locale,
    ) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let props = FormatProps::new(base.size);
    put(out, new(&TEXT_FORMAT_VT, "IDWriteTextFormat", &TEXT_FORMAT_IIDS, TextFormatData { base, props }));
    S_OK
}

extern "win64" fn FmtSetTextAlignment(this: u64, alignment: u32) -> u32 {
    if alignment > 3 {
        return E_INVALIDARG;
    }
    data_mut::<TextFormatData>(this).props.alignment = alignment;
    S_OK
}

extern "win64" fn FmtSetParagraphAlignment(this: u64, alignment: u32) -> u32 {
    if alignment > 2 {
        return E_INVALIDARG;
    }
    data_mut::<TextFormatData>(this).props.paragraph = alignment;
    S_OK
}

extern "win64" fn FmtSetWordWrapping(this: u64, wrapping: u32) -> u32 {
    if wrapping > 4 {
        return E_INVALIDARG;
    }
    data_mut::<TextFormatData>(this).props.wrapping = wrapping;
    S_OK
}

extern "win64" fn FmtSetReadingDirection(this: u64, reading: u32) -> u32 {
    if reading > 3 {
        return E_INVALIDARG;
    }
    data_mut::<TextFormatData>(this).props.reading = reading;
    S_OK
}

extern "win64" fn FmtSetFlowDirection(this: u64, flow: u32) -> u32 {
    if flow > 3 {
        return E_INVALIDARG;
    }
    data_mut::<TextFormatData>(this).props.flow = flow;
    S_OK
}

extern "win64" fn fmt_set_tab(this: u64, bits: u32) -> u32 {
    let v = f32::from_bits(bits);
    if !(v > 0.0 && v.is_finite()) {
        return E_INVALIDARG;
    }
    data_mut::<TextFormatData>(this).props.tab_stop = v;
    S_OK
}

xmm_jmp! {
    FmtSetIncrementalTabStop => fmt_set_tab ["movd edx, xmm1"];
}

extern "win64" fn fmt_set_trimming(this: u64, options: *const u8, sign: u64) -> u32 {
    if options.is_null() {
        return E_INVALIDARG;
    }
    let granularity = read_u32_at(options, 0);
    if granularity > 2 {
        return E_INVALIDARG;
    }
    let delimiter = read_u32_at(options, 4);
    let count = read_u32_at(options, 8);
    if count > 0 && (delimiter > 0x10FFFF || delimiter == 0) {
        return E_INVALIDARG;
    }
    let d = data_mut::<TextFormatData>(this);
    addref_obj(sign);
    release_obj(d.props.trim_sign);
    d.props.trim_sign = sign;
    d.props.trimming = (granularity, delimiter, count);
    S_OK
}

extern "win64" fn FmtSetTrimming(this: u64, options: *const u8, sign: u64) -> u32 {
    fmt_set_trimming(this, options, sign)
}

extern "win64" fn fmt_set_line_spacing(this: u64, method: u32, spacing_bits: u32, baseline_bits: u32) -> u32 {
    if method > 2 {
        return E_INVALIDARG;
    }
    let spacing = f32::from_bits(spacing_bits);
    let baseline = f32::from_bits(baseline_bits);
    if !spacing.is_finite() || !baseline.is_finite() || spacing < 0.0 || baseline < 0.0 {
        return E_INVALIDARG;
    }
    let d = data_mut::<TextFormatData>(this);
    d.props.line_method = method;
    d.props.line_spacing = spacing;
    d.props.line_baseline = baseline;
    S_OK
}

xmm_jmp! {
    FmtSetLineSpacing => fmt_set_line_spacing ["movd r8d, xmm2", "movd r9d, xmm3"];
}

extern "win64" fn FmtGetTextAlignment(this: u64) -> u32 {
    data::<TextFormatData>(this).props.alignment
}

extern "win64" fn FmtGetParagraphAlignment(this: u64) -> u32 {
    data::<TextFormatData>(this).props.paragraph
}

extern "win64" fn FmtGetWordWrapping(this: u64) -> u32 {
    data::<TextFormatData>(this).props.wrapping
}

extern "win64" fn FmtGetReadingDirection(this: u64) -> u32 {
    data::<TextFormatData>(this).props.reading
}

extern "win64" fn FmtGetFlowDirection(this: u64) -> u32 {
    data::<TextFormatData>(this).props.flow
}

extern "win64" fn fmt_get_tab(this: u64) -> u32 {
    data::<TextFormatData>(this).props.tab_stop.to_bits()
}

xmm_ret! {
    FmtGetIncrementalTabStop => fmt_get_tab;
}

extern "win64" fn fmt_get_trimming(this: u64, options: *mut u8, sign: *mut u64) -> u32 {
    if options.is_null() {
        return E_INVALIDARG;
    }
    let d = data::<TextFormatData>(this);
    put_u32(options, 0, d.props.trimming.0);
    put_u32(options, 4, d.props.trimming.1);
    put_u32(options, 8, d.props.trimming.2);
    if !sign.is_null() {
        addref_obj(d.props.trim_sign);
        put(sign, d.props.trim_sign);
    }
    S_OK
}

extern "win64" fn FmtGetTrimming(this: u64, options: *mut u8, sign: *mut u64) -> u32 {
    fmt_get_trimming(this, options, sign)
}

extern "win64" fn fmt_get_line_spacing(this: u64, method: *mut u32, spacing: *mut f32, baseline: *mut f32) -> u32 {
    if method.is_null() || spacing.is_null() || baseline.is_null() {
        return E_INVALIDARG;
    }
    let d = data::<TextFormatData>(this);
    put(method, d.props.line_method);
    // SAFETY: the caller's FLOAT outputs.
    unsafe {
        *spacing = d.props.line_spacing;
        *baseline = d.props.line_baseline;
    }
    S_OK
}

extern "win64" fn FmtGetLineSpacing(this: u64, method: *mut u32, spacing: *mut f32, baseline: *mut f32) -> u32 {
    fmt_get_line_spacing(this, method, spacing, baseline)
}

extern "win64" fn FmtGetFontCollection(this: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    put(out, collection(data::<TextFormatData>(this).base.system.clone()));
    S_OK
}

extern "win64" fn FmtGetFontFamilyNameLength(this: u64) -> u32 {
    wide_bytes(&data::<TextFormatData>(this).base.family).len() as u32
}

extern "win64" fn FmtGetFontFamilyName(this: u64, buf: *mut u16, size: u32) -> u32 {
    str_copy(&data::<TextFormatData>(this).base.family, buf, size)
}

extern "win64" fn FmtGetFontWeight(this: u64) -> u32 {
    data::<TextFormatData>(this).base.weight
}

extern "win64" fn FmtGetFontStyle(this: u64) -> u32 {
    data::<TextFormatData>(this).base.style
}

extern "win64" fn FmtGetFontStretch(this: u64) -> u32 {
    data::<TextFormatData>(this).base.stretch
}

extern "win64" fn fmt_get_size(this: u64) -> u32 {
    data::<TextFormatData>(this).base.size.to_bits()
}

xmm_ret! {
    FmtGetFontSize => fmt_get_size;
}

extern "win64" fn FmtGetLocaleNameLength(this: u64) -> u32 {
    wide_bytes(&data::<TextFormatData>(this).base.locale).len() as u32
}

extern "win64" fn FmtGetLocaleName(this: u64, buf: *mut u16, size: u32) -> u32 {
    str_copy(&data::<TextFormatData>(this).base.locale, buf, size)
}

// ---- IDWriteTypography ----------------------------------------------------------------------

struct TypographyData {
    features: Vec<(u32, u32)>,
}

static TYPOGRAPHY_VT: Slots<6> = Slots([
    qi as *const (),
    add_ref as _,
    release::<TypographyData> as _,
    TypoAddFontFeature as _,
    TypoGetFontFeatureCount as _,
    TypoGetFontFeature as _,
]);
static TYPOGRAPHY_IIDS: [Guid; 1] = [iids::TYPOGRAPHY];

pub(super) extern "win64" fn FactoryCreateTypography(_this: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    put(out, new(&TYPOGRAPHY_VT, "IDWriteTypography", &TYPOGRAPHY_IIDS, TypographyData { features: Vec::new() }));
    S_OK
}

/// DWRITE_FONT_FEATURE { nameTag: u32, parameter: u32 } is passed by value
/// in one 64-bit register.
extern "win64" fn TypoAddFontFeature(this: u64, feature: u64) -> u32 {
    let tag = (feature & 0xffff_ffff) as u32;
    let parameter = (feature >> 32) as u32;
    if tag == 0 {
        return E_INVALIDARG;
    }
    let d = data_mut::<TypographyData>(this);
    if d.features.len() >= 255 {
        return E_INVALIDARG;
    }
    if let Some(f) = d.features.iter_mut().find(|f| f.0 == tag) {
        f.1 = parameter;
    } else {
        d.features.push((tag, parameter));
    }
    S_OK
}

extern "win64" fn TypoGetFontFeatureCount(this: u64) -> u32 {
    data::<TypographyData>(this).features.len() as u32
}

extern "win64" fn TypoGetFontFeature(this: u64, index: u32, out: *mut u8) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    match data::<TypographyData>(this).features.get(index as usize) {
        Some(&(tag, parameter)) => {
            put_u32(out, 0, tag);
            put_u32(out, 4, parameter);
            S_OK
        }
        None => E_INVALIDARG,
    }
}

// ---- renderer call trampoline (soft-float) --------------------------------------------------

/// Calls a COM method whose third and fourth arguments are floats in
/// xmm2/xmm3 and whose fifth to eighth arguments are on the stack.
#[repr(C)]
struct RendererCall {
    func: u64,
    this: u64,
    ctx: u64,
    x_bits: u32,
    y_bits: u32,
    arg5: u64,
    arg6: u64,
    arg7: u64,
    arg8: u64,
}

#[unsafe(naked)]
unsafe extern "win64" fn call_renderer(call: *const RendererCall) -> u32 {
    core::arch::naked_asm!(
        "mov r10, rcx",
        "mov eax, [r10 + 24]",
        "movd xmm2, eax",
        "mov eax, [r10 + 28]",
        "movd xmm3, eax",
        "mov rax, [r10]",
        "mov rcx, [r10 + 8]",
        "mov rdx, [r10 + 16]",
        "sub rsp, 72",
        "mov r11, [r10 + 32]",
        "mov [rsp + 32], r11",
        "mov r11, [r10 + 40]",
        "mov [rsp + 40], r11",
        "mov r11, [r10 + 48]",
        "mov [rsp + 48], r11",
        "mov r11, [r10 + 56]",
        "mov [rsp + 56], r11",
        "call rax",
        "add rsp, 72",
        "ret",
    )
}

unsafe fn renderer_call(func: u64, this: u64, ctx: u64, x: f32, y: f32, a5: u64, a6: u64, a7: u64, a8: u64) -> u32 {
    let c = RendererCall {
        func,
        this,
        ctx,
        x_bits: x.to_bits(),
        y_bits: y.to_bits(),
        arg5: a5,
        arg6: a6,
        arg7: a7,
        arg8: a8,
    };
    // SAFETY: the trampoline loads the Win64 registers and stack arguments.
    unsafe { call_renderer(&c) }
}

unsafe fn com_method(obj: u64, slot: usize) -> u64 {
    // SAFETY: the caller's COM object has at least `slot` methods.
    unsafe { *(*(obj as *const *const u64)).add(slot) }
}

// ---- ellipsis trimming sign (IDWriteInlineObject) --------------------------------------------

struct EllipsisData {
    face: Option<Arc<FaceData>>,
    size: f32,
    glyphs: [u16; 3],
    advances: [f32; 3],
    width: f32,
    height: f32,
    baseline: f32,
}

static ELLIPSIS_VT: Slots<7> = Slots([
    qi as *const (),
    add_ref as _,
    release::<EllipsisData> as _,
    EllipsisDraw as _,
    EllipsisGetMetrics as _,
    EllipsisGetOverhang as _,
    EllipsisGetBreakConditions as _,
]);
static ELLIPSIS_IIDS: [Guid; 1] = [iids::INLINE_OBJECT];

static EN_US: [u16; 6] = [b'e' as u16, b'n' as u16, b'-' as u16, b'u' as u16, b's' as u16, 0];
static DOT_TEXT: [u16; 4] = [b'.' as u16, b'.' as u16, b'.' as u16, 0];
static DOT_CLUSTERS: [u16; 3] = [0, 1, 2];
static ZERO_OFFSETS: [[f32; 2]; 3] = [[0.0, 0.0]; 3];

fn ellipsis_for(base: &BaseStyle) -> EllipsisData {
    let st = CharStyle {
        system: base.system.clone(),
        family: base.family.clone(),
        weight: base.weight,
        style: base.style,
        stretch: base.stretch,
        size: base.size,
        locale: base.locale.clone(),
        underline: false,
        strikethrough: false,
        drawing_effect: 0,
        inline: 0,
        typography: 0,
    };
    let font = choose_font(&st, '.' as u32);
    let mut glyphs = [0u16; 3];
    let mut advances = [0.0f32; 3];
    let mut width = 0.0f32;
    let (mut height, mut baseline) = (base.size, base.size * 0.8);
    if let Some(f) = &font {
        let size = base.size;
        let upem = f.face.face.units_per_em as f32;
        for i in 0..3 {
            let g = f.face.face.glyph_index('.' as u32);
            glyphs[i] = g;
            let adv = f.face.face.h_metrics(g).0 as f32 * size / upem;
            advances[i] = adv;
            width += adv;
        }
        let (a, d, _) = f.face.face.vertical_metrics();
        height = (a as f32 + d as f32) * size / upem;
        baseline = a as f32 * size / upem;
    }
    EllipsisData { face: font.map(|f| f.face.clone()), size: base.size, glyphs, advances, width, height, baseline }
}

pub(super) extern "win64" fn FactoryCreateEllipsisTrimmingSign(_this: u64, format: u64, out: *mut u64) -> u32 {
    if out.is_null() || !is(format, &TEXT_FORMAT_VT) {
        return E_INVALIDARG;
    }
    let base = data::<TextFormatData>(format).base.clone();
    put(out, new(&ELLIPSIS_VT, "IDWriteEllipsisTrimmingSign", &ELLIPSIS_IIDS, ellipsis_for(&base)));
    S_OK
}

#[repr(C)]
struct GlyphRunAbi {
    face: u64,
    em: f32,
    count: u32,
    glyphs: *const u16,
    advances: *const f32,
    offsets: *const [f32; 2],
    sideways: i32,
    bidi: u32,
}

#[repr(C)]
struct RunDescAbi {
    locale: *const u16,
    string: *const u16,
    len: u32,
    pad: u32,
    clusters: *const u16,
    pos: u32,
    pad2: u32,
}

extern "win64" fn ellipsis_draw_impl(
    this: u64,
    ctx: u64,
    renderer: u64,
    x_bits: u32,
    y_bits: u32,
    _sideways: u32,
    _rtl: u32,
    effect: u64,
) -> u32 {
    if renderer == 0 {
        return E_INVALIDARG;
    }
    let d = data::<EllipsisData>(this);
    let Some(fd) = &d.face else { return S_OK };
    let fo = face(fd.clone());
    let run = GlyphRunAbi {
        face: fo,
        em: d.size,
        count: 3,
        glyphs: d.glyphs.as_ptr(),
        advances: d.advances.as_ptr(),
        offsets: ZERO_OFFSETS.as_ptr(),
        sideways: 0,
        bidi: 0,
    };
    let desc = RunDescAbi {
        locale: EN_US.as_ptr(),
        string: DOT_TEXT.as_ptr(),
        len: 3,
        pad: 0,
        clusters: DOT_CLUSTERS.as_ptr(),
        pos: 0,
        pad2: 0,
    };
    let func = unsafe { com_method(renderer, 6) };
    // SAFETY: the renderer's DrawGlyphRun.
    unsafe {
        renderer_call(
            func,
            renderer,
            ctx,
            f32::from_bits(x_bits),
            f32::from_bits(y_bits),
            0,
            &run as *const GlyphRunAbi as u64,
            &desc as *const RunDescAbi as u64,
            effect,
        );
    }
    release_obj(fo);
    S_OK
}

xmm_jmp! {
    EllipsisDraw => ellipsis_draw_impl ["movd r9d, xmm3"];
}

extern "win64" fn EllipsisGetMetrics(this: u64, out: *mut u8) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let d = data::<EllipsisData>(this);
    put_f32(out, 0, d.width);
    put_f32(out, 4, d.height);
    put_f32(out, 8, d.baseline);
    put_i32(out, 12, 0);
    S_OK
}

extern "win64" fn EllipsisGetOverhang(_this: u64, out: *mut u8) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    for i in 0..4 {
        put_f32(out, i * 4, 0.0);
    }
    S_OK
}

extern "win64" fn EllipsisGetBreakConditions(_this: u64, before: *mut u32, after: *mut u32) -> u32 {
    if before.is_null() || after.is_null() {
        return E_INVALIDARG;
    }
    put(before, 0);
    put(after, 0);
    S_OK
}

// ---- text layout ---------------------------------------------------------------------------

#[derive(Clone)]
struct CharStyle {
    system: Arc<System>,
    family: Arc<String>,
    weight: u32,
    style: u32,
    stretch: u32,
    size: f32,
    locale: Arc<String>,
    underline: bool,
    strikethrough: bool,
    drawing_effect: u64,
    inline: u64,
    typography: u64,
}

struct Override {
    start: u32,
    len: u32,
    system: Option<Arc<System>>,
    family: Option<Arc<String>>,
    weight: Option<u32>,
    style: Option<u32>,
    stretch: Option<u32>,
    size: Option<f32>,
    underline: Option<bool>,
    strikethrough: Option<bool>,
    drawing_effect: Option<u64>,
    inline: Option<u64>,
    typography: Option<u64>,
    locale: Option<Arc<String>>,
}

impl Override {
    fn new(start: u32, len: u32) -> Override {
        Override {
            start,
            len,
            system: None,
            family: None,
            weight: None,
            style: None,
            stretch: None,
            size: None,
            underline: None,
            strikethrough: None,
            drawing_effect: None,
            inline: None,
            typography: None,
            locale: None,
        }
    }
}

impl Drop for Override {
    fn drop(&mut self) {
        if let Some(p) = self.drawing_effect {
            release_obj(p);
        }
        if let Some(p) = self.inline {
            release_obj(p);
        }
        if let Some(p) = self.typography {
            release_obj(p);
        }
    }
}

#[derive(Clone)]
struct Cluster {
    pos: u32,
    len: u16,
    glyph: u16,
    font: Option<Arc<FontEntry>>,
    inline_obj: u64,
    size: f32,
    advance: f32,
    x: f32,
    is_ws: bool,
    is_newline: bool,
    can_wrap: bool,
    underline: bool,
    strikethrough: bool,
    drawing_effect: u64,
    locale: Arc<String>,
    trimmed: bool,
    inline_h: f32,
    inline_baseline: f32,
}

#[derive(Clone)]
struct Line {
    first: usize,
    count: usize,
    start_pos: u32,
    length: u32,
    trailing_ws: u32,
    newline_len: u32,
    height: f32,
    baseline: f32,
    y: f32,
    x_off: f32,
    width: f32,
    is_trimmed: bool,
    ellipsis_x: f32,
}

struct Computed {
    clusters: Vec<Cluster>,
    lines: Vec<Line>,
    width: f32,
    width_trailing: f32,
    height: f32,
    left: f32,
    top: f32,
}

struct LayoutData {
    text: Vec<u16>,
    base: BaseStyle,
    props: FormatProps,
    overrides: Vec<Override>,
    max_width: f32,
    max_height: f32,
    layout: Computed,
}

impl Drop for LayoutData {
    fn drop(&mut self) {
        release_obj(self.props.trim_sign);
    }
}

fn font_vertical(f: &FontEntry, size: f32) -> (f32, f32, f32) {
    let upem = f.face.face.units_per_em as f32;
    let (a, d, g) = f.face.face.vertical_metrics();
    let s = size / upem;
    (a as f32 * s, d as f32 * s, g as f32 * s)
}

fn family_font(s: &System, name: &str, weight: u32, stretch: u32, style: u32) -> Option<Arc<FontEntry>> {
    let fi = s.families.iter().position(|f| f.0.eq_ignore_ascii_case(name)).or_else(|| find_family(s, name))?;
    best_in(s, fi, weight, stretch, style).cloned()
}

fn choose_font(st: &CharStyle, cp: u32) -> Option<Arc<FontEntry>> {
    let requested = family_font(&st.system, &st.family, st.weight, st.stretch, st.style);
    if let Some(f) = &requested {
        if neutral(cp) || f.face.face.glyph_index(cp) != 0 {
            return Some(f.clone());
        }
    }
    if let Some(f) = fallback_for(&st.system, cp, st.weight, st.stretch, st.style) {
        return Some(f);
    }
    requested.or_else(|| st.system.families.first().and_then(|fam| fam.1.first().cloned()))
}

fn style_at(d: &LayoutData, pos: u32) -> CharStyle {
    let mut st = CharStyle {
        system: d.base.system.clone(),
        family: d.base.family.clone(),
        weight: d.base.weight,
        style: d.base.style,
        stretch: d.base.stretch,
        size: d.base.size,
        locale: d.base.locale.clone(),
        underline: false,
        strikethrough: false,
        drawing_effect: 0,
        inline: 0,
        typography: 0,
    };
    for o in &d.overrides {
        if pos >= o.start && pos < o.start.saturating_add(o.len) {
            if let Some(v) = &o.system {
                st.system = v.clone();
            }
            if let Some(v) = &o.family {
                st.family = v.clone();
            }
            if let Some(v) = o.weight {
                st.weight = v;
            }
            if let Some(v) = o.style {
                st.style = v;
            }
            if let Some(v) = o.stretch {
                st.stretch = v;
            }
            if let Some(v) = o.size {
                st.size = v;
            }
            if let Some(v) = &o.locale {
                st.locale = v.clone();
            }
            if let Some(v) = o.underline {
                st.underline = v;
            }
            if let Some(v) = o.strikethrough {
                st.strikethrough = v;
            }
            if let Some(v) = o.drawing_effect {
                st.drawing_effect = v;
            }
            if let Some(v) = o.inline {
                st.inline = v;
            }
            if let Some(v) = o.typography {
                st.typography = v;
            }
        }
    }
    st
}

fn inline_metrics(obj: u64) -> (f32, f32, f32) {
    if obj == 0 {
        return (0.0, 0.0, 0.0);
    }
    let mut m = [0u8; 16];
    let func = unsafe { com_method(obj, 4) };
    // SAFETY: IDWriteInlineObject::GetMetrics.
    let hr = unsafe {
        let f: extern "win64" fn(u64, *mut u8) -> u32 = core::mem::transmute(func);
        f(obj, m.as_mut_ptr())
    };
    if hr != S_OK {
        return (0.0, 0.0, 0.0);
    }
    (f32_at(m.as_ptr(), 0), f32_at(m.as_ptr(), 4), f32_at(m.as_ptr(), 8))
}

fn break_after(cp: u32) -> bool {
    matches!(cp, 0x20 | 0x09 | 0x2D | 0x2010 | 0x3000 | 0x2E41 | 0x3001)
        || (0x4E00..=0x9FFF).contains(&cp)
        || (0x3040..=0x30FF).contains(&cp)
}

fn is_ws(cp: u32) -> bool {
    matches!(cp, 0x20 | 0x09 | 0x00A0 | 0x3000)
}

fn width_excluding_trailing(clusters: &[Cluster], ids: &[usize]) -> f32 {
    let mut end = ids.len();
    while end > 0 && clusters[ids[end - 1]].is_ws {
        end -= 1;
    }
    let mut w = 0.0f32;
    for &id in &ids[..end] {
        w += clusters[id].advance;
    }
    w
}

fn reflow(d: &mut LayoutData) {
    let text_len = d.text.len();
    let max_w = d.max_width;
    let wrapping = d.props.wrapping;
    let trimming = d.props.trimming.0;
    let trim_sign = d.props.trim_sign;
    let can_wrap_any = wrapping != 1 && max_w.is_finite() && max_w > 0.0;
    let mut clusters: Vec<Cluster> = Vec::new();
    let mut lines: Vec<Vec<usize>> = Vec::new();
    let mut cur: Vec<usize> = Vec::new();
    let mut pos = 0usize;
    while pos < text_len {
        let st = style_at(d, pos as u32);
        if st.inline != 0 {
            let end_same = |p: usize| style_at(d, p as u32).inline == st.inline;
            let mut end = pos + 1;
            while end < text_len && end_same(end) {
                end += 1;
            }
            let (w, h, b) = inline_metrics(st.inline);
            let adv = w.max(0.0);
            let idx = clusters.len();
            clusters.push(Cluster {
                pos: pos as u32,
                len: (end - pos) as u16,
                glyph: 0,
                font: None,
                inline_obj: st.inline,
                size: st.size,
                advance: adv,
                x: 0.0,
                is_ws: false,
                is_newline: false,
                can_wrap: false,
                underline: false,
                strikethrough: false,
                drawing_effect: st.drawing_effect,
                locale: st.locale.clone(),
                trimmed: false,
                inline_h: h.max(0.0),
                inline_baseline: b,
            });
            if can_wrap_any && !cur.is_empty() && width_excluding_trailing(&clusters, &cur) + adv > max_w {
                wrap_line(&clusters, &mut cur, &mut lines);
            }
            cur.push(idx);
            pos = end;
            continue;
        }
        let (cp, units) = if (0xD800..=0xDBFF).contains(&d.text[pos]) && pos + 1 < text_len {
            let hi = d.text[pos] as u32;
            let lo = d.text[pos + 1] as u32;
            if (0xDC00..=0xDFFF).contains(&lo) {
                (0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00), 2usize)
            } else {
                (0xFFFD, 1usize)
            }
        } else if (0xD800..=0xDFFF).contains(&d.text[pos]) {
            (0xFFFD, 1usize)
        } else {
            (d.text[pos] as u32, 1usize)
        };
        let newline = cp == 0x0A || cp == 0x0D || cp == 0x2028 || cp == 0x2029;
        let mut units = units;
        if cp == 0x0D && pos + 1 < text_len && d.text[pos + 1] == 0x0A {
            units = 2;
        }
        let font = choose_font(&st, if cp == 0x09 { 0x20 } else { cp });
        let mut glyph = 0u16;
        let mut advance = 0.0f32;
        if newline {
            advance = 0.0;
        } else if cp == 0x09 {
            if let Some(f) = &font {
                glyph = f.face.face.glyph_index(0x20);
            }
            let tab = if d.props.tab_stop > 0.0 { d.props.tab_stop } else { st.size * 8.0 };
            let cur_w: f32 = cur.iter().map(|&i| clusters[i].advance).sum();
            let q = (cur_w / tab) as i64 as f32;
            let fl = if q > cur_w / tab { q - 1.0 } else { q };
            let next = (fl + 1.0) * tab;
            advance = (next - cur_w).max(0.0);
        } else if let Some(f) = &font {
            glyph = f.face.face.glyph_index(cp);
            let upem = f.face.face.units_per_em as f32;
            advance = f.face.face.h_metrics(glyph).0 as f32 * st.size / upem;
        }
        let ws = is_ws(cp);
        let can_wrap = ws || break_after(cp);
        let idx = clusters.len();
        clusters.push(Cluster {
            pos: pos as u32,
            len: units as u16,
            glyph,
            font,
            inline_obj: 0,
            size: st.size,
            advance,
            x: 0.0,
            is_ws: ws,
            is_newline: newline,
            can_wrap,
            underline: st.underline,
            strikethrough: st.strikethrough,
            drawing_effect: st.drawing_effect,
            locale: st.locale.clone(),
            trimmed: false,
            inline_h: 0.0,
            inline_baseline: 0.0,
        });
        if newline {
            cur.push(idx);
            lines.push(core::mem::take(&mut cur));
            pos += units;
            continue;
        }
        if can_wrap_any && !ws && !cur.is_empty() && width_excluding_trailing(&clusters, &cur) + advance > max_w {
            wrap_line(&clusters, &mut cur, &mut lines);
        }
        cur.push(idx);
        pos += units;
    }
    if !cur.is_empty() || lines.is_empty() {
        lines.push(cur);
    } else if clusters.last().is_some_and(|c| c.is_newline) {
        lines.push(Vec::new());
    }

    // Metrics per line.
    let mut out_lines: Vec<Line> = Vec::new();
    let mut y = 0.0f32;
    let mut max_line_width = 0.0f32;
    let mut max_line_width_trailing = 0.0f32;
    let mut consumed = 0usize;
    let mut default_font_cache: Option<(f32, f32, f32)> = None;
    for ids in &lines {
        let first = consumed;
        let count = ids.len();
        consumed += count;
        let (mut asc, mut desc, mut gap) = (0.0f32, 0.0f32, 0.0f32);
        let mut have_metrics = false;
        for &id in ids {
            let c = &clusters[id];
            if c.inline_obj != 0 {
                asc = asc.max(c.inline_baseline);
                desc = desc.max((c.inline_h - c.inline_baseline).max(0.0));
                have_metrics = true;
            } else if let Some(f) = &c.font {
                let (a, dd, g) = font_vertical(f, c.size);
                asc = asc.max(a);
                desc = desc.max(dd);
                gap = gap.max(g);
                have_metrics = true;
            }
        }
        if !have_metrics || ids.iter().all(|&id| clusters[id].font.is_none() && clusters[id].inline_obj == 0) {
            let st = CharStyle {
                system: d.base.system.clone(),
                family: d.base.family.clone(),
                weight: d.base.weight,
                style: d.base.style,
                stretch: d.base.stretch,
                size: d.base.size,
                locale: d.base.locale.clone(),
                underline: false,
                strikethrough: false,
                drawing_effect: 0,
                inline: 0,
                typography: 0,
            };
            let (a, dd, g) = *default_font_cache.get_or_insert_with(|| {
                choose_font(&st, ' ' as u32).map(|f| font_vertical(&f, d.base.size)).unwrap_or((
                    d.base.size * 0.8,
                    d.base.size * 0.2,
                    0.0,
                ))
            });
            asc = a;
            desc = dd;
            gap = g;
        }
        let natural = asc + desc + gap;
        let (line_h, mut baseline) = match d.props.line_method {
            1 => (
                if d.props.line_spacing > 0.0 { d.props.line_spacing } else { natural },
                if d.props.line_baseline > 0.0 { d.props.line_baseline } else { asc },
            ),
            2 => (
                natural * if d.props.line_spacing > 0.0 { d.props.line_spacing } else { 1.0 },
                if d.props.line_baseline > 0.0 { asc * d.props.line_baseline } else { asc },
            ),
            _ => (natural, asc),
        };
        let line_h = if line_h > 0.0 { line_h } else { d.base.size };
        if baseline <= 0.0 {
            baseline = asc;
        }

        let mut length = 0u32;
        let mut trailing_ws = 0u32;
        let mut newline_len = 0u32;
        for &id in ids.iter() {
            length += clusters[id].len as u32;
        }
        let mut end = ids.len();
        if end > 0 && clusters[ids[end - 1]].is_newline {
            newline_len = clusters[ids[end - 1]].len as u32;
            end -= 1;
        }
        let mut trailing_adv = 0.0f32;
        for &id in ids[..end].iter().rev() {
            if clusters[id].is_ws {
                trailing_ws += clusters[id].len as u32;
                trailing_adv += clusters[id].advance;
            } else {
                break;
            }
        }
        let mut total = 0.0f32;
        for &id in ids.iter() {
            if !clusters[id].trimmed {
                total += clusters[id].advance;
            }
        }
        let mut excl = total - trailing_adv;

        // Trimming a line that still overflows (e.g. NO_WRAP).
        let mut trimmed = false;
        if trimming != 0 && max_w.is_finite() && max_w > 0.0 && excl > max_w + 0.01 {
            let ell_w = if trim_sign != 0 { inline_metrics(trim_sign).0.max(0.0) } else { 0.0 };
            let mut kept = excl;
            for &id in ids.iter().rev() {
                if clusters[id].is_newline {
                    continue;
                }
                if kept + ell_w <= max_w + 0.01 {
                    break;
                }
                if !clusters[id].trimmed {
                    clusters[id].trimmed = true;
                    kept -= clusters[id].advance;
                }
                if kept <= 0.0 {
                    break;
                }
            }
            trimmed = true;
            total = 0.0;
            for &id in ids.iter() {
                if !clusters[id].trimmed {
                    total += clusters[id].advance;
                }
            }
            excl = (total - trailing_adv).max(0.0);
        }
        let ell_w = if trimmed && trim_sign != 0 { inline_metrics(trim_sign).0.max(0.0) } else { 0.0 };
        let width = (excl + ell_w).max(0.0);
        let width_trailing = (total + ell_w).max(0.0);
        let x_off = if max_w.is_finite() && max_w > 0.0 {
            match d.props.alignment {
                1 => (max_w - width).max(0.0),
                2 => ((max_w - width) * 0.5).max(0.0),
                _ => 0.0,
            }
        } else {
            0.0
        };
        let mut cum = 0.0f32;
        for &id in ids.iter() {
            let c = &mut clusters[id];
            c.x = x_off + cum;
            if !c.trimmed {
                cum += c.advance;
            }
        }
        let start_pos = if first < clusters.len() { clusters[first].pos } else { text_len as u32 };
        max_line_width = max_line_width.max(width);
        max_line_width_trailing = max_line_width_trailing.max(width_trailing);
        out_lines.push(Line {
            first,
            count,
            start_pos,
            length,
            trailing_ws,
            newline_len,
            height: line_h,
            baseline,
            y,
            x_off,
            width,
            is_trimmed: trimmed,
            ellipsis_x: x_off + (width - ell_w).max(0.0),
        });
        y += line_h;
    }
    let total_h = y;
    let para_off = if max_w.is_finite() && d.max_height.is_finite() && d.max_height > 0.0 {
        match d.props.paragraph {
            1 => (d.max_height - total_h).max(0.0),
            2 => ((d.max_height - total_h) * 0.5).max(0.0),
            _ => 0.0,
        }
    } else {
        0.0
    };
    for l in &mut out_lines {
        l.y += para_off;
    }
    let left = out_lines.iter().map(|l| l.x_off).fold(f32::INFINITY, f32::min);
    let left = if left.is_finite() { left } else { 0.0 };
    d.layout = Computed {
        clusters,
        lines: out_lines,
        width: max_line_width,
        width_trailing: max_line_width_trailing,
        height: total_h,
        left,
        top: para_off,
    };
}

fn wrap_line(clusters: &[Cluster], cur: &mut Vec<usize>, lines: &mut Vec<Vec<usize>>) {
    if cur.is_empty() {
        return;
    }
    let last_break = cur.iter().rposition(|&id| clusters[id].can_wrap);
    match last_break {
        Some(bi) => {
            if bi + 1 == cur.len() {
                lines.push(core::mem::take(cur));
            } else {
                let tail: Vec<usize> = cur.split_off(bi + 1);
                lines.push(core::mem::take(cur));
                *cur = tail;
            }
        }
        None => lines.push(core::mem::take(cur)),
    }
}

pub(super) extern "win64" fn FactoryCreateTextLayout(
    _this: u64,
    string: *const u16,
    len: u32,
    format: u64,
    max_w_bits: u64,
    max_h_bits: u64,
    out: *mut u64,
) -> u32 {
    if out.is_null() || (string.is_null() && len > 0) || !is(format, &TEXT_FORMAT_VT) {
        return E_INVALIDARG;
    }
    put(out, 0);
    let max_width = f32::from_bits((max_w_bits & 0xffff_ffff) as u32);
    let max_height = f32::from_bits((max_h_bits & 0xffff_ffff) as u32);
    if !(max_width > 0.0 && max_width.is_finite()) || !(max_height > 0.0 && max_height.is_finite()) {
        return E_INVALIDARG;
    }
    let text = if len == 0 {
        Vec::new()
    } else {
        // SAFETY: the caller's string of `len` UTF-16 units.
        unsafe { core::slice::from_raw_parts(string, len as usize) }.to_vec()
    };
    let fmt = data::<TextFormatData>(format);
    let mut base = fmt.base.clone();
    // The layout owns the system collection it was created from.
    base.system = fmt.base.system.clone();
    let props = fmt.props.clone_owned();
    let mut d = LayoutData {
        text,
        base,
        props,
        overrides: Vec::new(),
        max_width,
        max_height,
        layout: Computed {
            clusters: Vec::new(),
            lines: Vec::new(),
            width: 0.0,
            width_trailing: 0.0,
            height: 0.0,
            left: 0.0,
            top: 0.0,
        },
    };
    reflow(&mut d);
    put(out, new(&TEXT_LAYOUT_VT, "IDWriteTextLayout", &TEXT_LAYOUT_IIDS, d));
    S_OK
}

pub(super) extern "win64" fn FactoryCreateGdiCompatibleTextLayout(
    _this: u64,
    string: *const u16,
    len: u32,
    format: u64,
    max_w_bits: u64,
    max_h_bits: u64,
    _ppd_bits: u64,
    _transform: u64,
    _use_gdi: u64,
    out: *mut u64,
) -> u32 {
    FactoryCreateTextLayout(0, string, len, format, max_w_bits, max_h_bits, out)
}

fn check_range(d: &LayoutData, range: u64) -> Result<(u32, u32), u32> {
    let (start, len) = range_parts(range);
    if len == 0 {
        return Err(E_INVALIDARG);
    }
    let end = start.checked_add(len).ok_or(E_INVALIDARG)?;
    if end as usize > d.text.len() {
        return Err(E_INVALIDARG);
    }
    Ok((start, len))
}

fn reflow_this(this: u64) {
    let d = data_mut::<LayoutData>(this);
    reflow(d);
}

// Layout's IDWriteTextFormat methods.

extern "win64" fn LaySetTextAlignment(this: u64, alignment: u32) -> u32 {
    if alignment > 3 {
        return E_INVALIDARG;
    }
    data_mut::<LayoutData>(this).props.alignment = alignment;
    reflow_this(this);
    S_OK
}

extern "win64" fn LaySetParagraphAlignment(this: u64, alignment: u32) -> u32 {
    if alignment > 2 {
        return E_INVALIDARG;
    }
    data_mut::<LayoutData>(this).props.paragraph = alignment;
    reflow_this(this);
    S_OK
}

extern "win64" fn LaySetWordWrapping(this: u64, wrapping: u32) -> u32 {
    if wrapping > 4 {
        return E_INVALIDARG;
    }
    data_mut::<LayoutData>(this).props.wrapping = wrapping;
    reflow_this(this);
    S_OK
}

extern "win64" fn LaySetReadingDirection(this: u64, reading: u32) -> u32 {
    if reading > 3 {
        return E_INVALIDARG;
    }
    data_mut::<LayoutData>(this).props.reading = reading;
    reflow_this(this);
    S_OK
}

extern "win64" fn LaySetFlowDirection(this: u64, flow: u32) -> u32 {
    if flow > 3 {
        return E_INVALIDARG;
    }
    data_mut::<LayoutData>(this).props.flow = flow;
    reflow_this(this);
    S_OK
}

extern "win64" fn lay_set_tab(this: u64, bits: u32) -> u32 {
    let v = f32::from_bits(bits);
    if !(v > 0.0 && v.is_finite()) {
        return E_INVALIDARG;
    }
    data_mut::<LayoutData>(this).props.tab_stop = v;
    reflow_this(this);
    S_OK
}

xmm_jmp! {
    LaySetIncrementalTabStop => lay_set_tab ["movd edx, xmm1"];
}

extern "win64" fn lay_set_trimming(this: u64, options: *const u8, sign: u64) -> u32 {
    if options.is_null() {
        return E_INVALIDARG;
    }
    let granularity = read_u32_at(options, 0);
    if granularity > 2 {
        return E_INVALIDARG;
    }
    let delimiter = read_u32_at(options, 4);
    let count = read_u32_at(options, 8);
    if count > 0 && (delimiter > 0x10FFFF || delimiter == 0) {
        return E_INVALIDARG;
    }
    {
        let d = data_mut::<LayoutData>(this);
        addref_obj(sign);
        release_obj(d.props.trim_sign);
        d.props.trim_sign = sign;
        d.props.trimming = (granularity, delimiter, count);
    }
    reflow_this(this);
    S_OK
}

extern "win64" fn LaySetTrimming(this: u64, options: *const u8, sign: u64) -> u32 {
    lay_set_trimming(this, options, sign)
}

extern "win64" fn lay_set_line_spacing(this: u64, method: u32, spacing_bits: u32, baseline_bits: u32) -> u32 {
    if method > 2 {
        return E_INVALIDARG;
    }
    let spacing = f32::from_bits(spacing_bits);
    let baseline = f32::from_bits(baseline_bits);
    if !spacing.is_finite() || !baseline.is_finite() || spacing < 0.0 || baseline < 0.0 {
        return E_INVALIDARG;
    }
    {
        let d = data_mut::<LayoutData>(this);
        d.props.line_method = method;
        d.props.line_spacing = spacing;
        d.props.line_baseline = baseline;
    }
    reflow_this(this);
    S_OK
}

xmm_jmp! {
    LaySetLineSpacing => lay_set_line_spacing ["movd r8d, xmm2", "movd r9d, xmm3"];
}

extern "win64" fn LayGetTextAlignment(this: u64) -> u32 {
    data::<LayoutData>(this).props.alignment
}
extern "win64" fn LayGetParagraphAlignment(this: u64) -> u32 {
    data::<LayoutData>(this).props.paragraph
}
extern "win64" fn LayGetWordWrapping(this: u64) -> u32 {
    data::<LayoutData>(this).props.wrapping
}
extern "win64" fn LayGetReadingDirection(this: u64) -> u32 {
    data::<LayoutData>(this).props.reading
}
extern "win64" fn LayGetFlowDirection(this: u64) -> u32 {
    data::<LayoutData>(this).props.flow
}
extern "win64" fn lay_get_tab(this: u64) -> u32 {
    data::<LayoutData>(this).props.tab_stop.to_bits()
}
xmm_ret! {
    LayGetIncrementalTabStop => lay_get_tab;
}
extern "win64" fn lay_get_trimming(this: u64, options: *mut u8, sign: *mut u64) -> u32 {
    if options.is_null() {
        return E_INVALIDARG;
    }
    let d = data::<LayoutData>(this);
    put_u32(options, 0, d.props.trimming.0);
    put_u32(options, 4, d.props.trimming.1);
    put_u32(options, 8, d.props.trimming.2);
    if !sign.is_null() {
        addref_obj(d.props.trim_sign);
        put(sign, d.props.trim_sign);
    }
    S_OK
}
extern "win64" fn LayGetTrimming(this: u64, options: *mut u8, sign: *mut u64) -> u32 {
    lay_get_trimming(this, options, sign)
}
extern "win64" fn lay_get_line_spacing(this: u64, method: *mut u32, spacing: *mut f32, baseline: *mut f32) -> u32 {
    if method.is_null() || spacing.is_null() || baseline.is_null() {
        return E_INVALIDARG;
    }
    let d = data::<LayoutData>(this);
    put(method, d.props.line_method);
    // SAFETY: the caller's FLOAT outputs.
    unsafe {
        *spacing = d.props.line_spacing;
        *baseline = d.props.line_baseline;
    }
    S_OK
}
extern "win64" fn LayGetLineSpacing(this: u64, method: *mut u32, spacing: *mut f32, baseline: *mut f32) -> u32 {
    lay_get_line_spacing(this, method, spacing, baseline)
}
extern "win64" fn LayGetFontCollection(this: u64, out: *mut u64) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    put(out, collection(data::<LayoutData>(this).base.system.clone()));
    S_OK
}
extern "win64" fn LayGetFontFamilyNameLength(this: u64) -> u32 {
    wide_bytes(&data::<LayoutData>(this).base.family).len() as u32
}
extern "win64" fn LayGetFontFamilyName(this: u64, buf: *mut u16, size: u32) -> u32 {
    str_copy(&data::<LayoutData>(this).base.family, buf, size)
}
extern "win64" fn LayGetFontWeight(this: u64) -> u32 {
    data::<LayoutData>(this).base.weight
}
extern "win64" fn LayGetFontStyle(this: u64) -> u32 {
    data::<LayoutData>(this).base.style
}
extern "win64" fn LayGetFontStretch(this: u64) -> u32 {
    data::<LayoutData>(this).base.stretch
}
extern "win64" fn lay_get_size(this: u64) -> u32 {
    data::<LayoutData>(this).base.size.to_bits()
}
xmm_ret! {
    LayGetFontSize => lay_get_size;
}
extern "win64" fn LayGetLocaleNameLength(this: u64) -> u32 {
    wide_bytes(&data::<LayoutData>(this).base.locale).len() as u32
}
extern "win64" fn LayGetLocaleName(this: u64, buf: *mut u16, size: u32) -> u32 {
    str_copy(&data::<LayoutData>(this).base.locale, buf, size)
}

// Layout setters.

fn push_override(this: u64, range: u64, mut o: Override) -> Result<(), u32> {
    let d = data_mut::<LayoutData>(this);
    let (start, len) = check_range(d, range)?;
    o.start = start;
    o.len = len;
    d.overrides.push(o);
    reflow(d);
    Ok(())
}

extern "win64" fn lay_set_max_width(this: u64, bits: u32) -> u32 {
    let v = f32::from_bits(bits);
    if !(v > 0.0 && v.is_finite()) {
        return E_INVALIDARG;
    }
    data_mut::<LayoutData>(this).max_width = v;
    reflow_this(this);
    S_OK
}
xmm_jmp! {
    LaySetMaxWidth => lay_set_max_width ["movd edx, xmm1"];
}

extern "win64" fn lay_set_max_height(this: u64, bits: u32) -> u32 {
    let v = f32::from_bits(bits);
    if !(v > 0.0 && v.is_finite()) {
        return E_INVALIDARG;
    }
    data_mut::<LayoutData>(this).max_height = v;
    reflow_this(this);
    S_OK
}
xmm_jmp! {
    LaySetMaxHeight => lay_set_max_height ["movd edx, xmm1"];
}

extern "win64" fn lay_get_max_width(this: u64) -> u32 {
    data::<LayoutData>(this).max_width.to_bits()
}
extern "win64" fn lay_get_max_height(this: u64) -> u32 {
    data::<LayoutData>(this).max_height.to_bits()
}
xmm_ret! {
    LayGetMaxWidth => lay_get_max_width;
    LayGetMaxHeight => lay_get_max_height;
}

extern "win64" fn LaySetFontCollection(this: u64, collection: u64, range: u64) -> u32 {
    if collection == 0 {
        return E_INVALIDARG;
    }
    let sys = if is(collection, &COLLECTION_VT) { data::<Arc<System>>(collection).clone() } else { system() };
    let mut o = Override::new(0, 0);
    o.system = Some(sys);
    match push_override(this, range, o) {
        Ok(()) => S_OK,
        Err(e) => e,
    }
}

extern "win64" fn LaySetFontFamilyName(this: u64, name: *const u16, range: u64) -> u32 {
    if name.is_null() {
        return E_INVALIDARG;
    }
    let Some(s) = wide_to_string(name) else { return E_INVALIDARG };
    if s.is_empty() {
        return E_INVALIDARG;
    }
    let mut o = Override::new(0, 0);
    o.family = Some(Arc::new(s));
    match push_override(this, range, o) {
        Ok(()) => S_OK,
        Err(e) => e,
    }
}

extern "win64" fn LaySetFontWeight(this: u64, weight: u32, range: u64) -> u32 {
    if !(100..=950).contains(&weight) {
        return E_INVALIDARG;
    }
    let mut o = Override::new(0, 0);
    o.weight = Some(weight);
    match push_override(this, range, o) {
        Ok(()) => S_OK,
        Err(e) => e,
    }
}

extern "win64" fn LaySetFontStyle(this: u64, style: u32, range: u64) -> u32 {
    if style > 2 {
        return E_INVALIDARG;
    }
    let mut o = Override::new(0, 0);
    o.style = Some(style);
    match push_override(this, range, o) {
        Ok(()) => S_OK,
        Err(e) => e,
    }
}

extern "win64" fn LaySetFontStretch(this: u64, stretch: u32, range: u64) -> u32 {
    if !(1..=9).contains(&stretch) {
        return E_INVALIDARG;
    }
    let mut o = Override::new(0, 0);
    o.stretch = Some(stretch);
    match push_override(this, range, o) {
        Ok(()) => S_OK,
        Err(e) => e,
    }
}

extern "win64" fn lay_set_font_size(this: u64, bits: u32, range: u64) -> u32 {
    let v = f32::from_bits(bits);
    if !(v > 0.0 && v.is_finite()) {
        return E_INVALIDARG;
    }
    let mut o = Override::new(0, 0);
    o.size = Some(v);
    match push_override(this, range, o) {
        Ok(()) => S_OK,
        Err(e) => e,
    }
}
xmm_jmp! {
    LaySetFontSize => lay_set_font_size ["movd edx, xmm1"];
}

extern "win64" fn LaySetUnderline(this: u64, underline: u32, range: u64) -> u32 {
    let mut o = Override::new(0, 0);
    o.underline = Some(underline != 0);
    match push_override(this, range, o) {
        Ok(()) => S_OK,
        Err(e) => e,
    }
}

extern "win64" fn LaySetStrikethrough(this: u64, strike: u32, range: u64) -> u32 {
    let mut o = Override::new(0, 0);
    o.strikethrough = Some(strike != 0);
    match push_override(this, range, o) {
        Ok(()) => S_OK,
        Err(e) => e,
    }
}

extern "win64" fn LaySetDrawingEffect(this: u64, effect: u64, range: u64) -> u32 {
    addref_obj(effect);
    let mut o = Override::new(0, 0);
    o.drawing_effect = Some(effect);
    match push_override(this, range, o) {
        Ok(()) => S_OK,
        Err(e) => {
            release_obj(effect);
            e
        }
    }
}

extern "win64" fn LaySetInlineObject(this: u64, object: u64, range: u64) -> u32 {
    if object == 0 {
        return E_INVALIDARG;
    }
    addref_obj(object);
    let mut o = Override::new(0, 0);
    o.inline = Some(object);
    match push_override(this, range, o) {
        Ok(()) => S_OK,
        Err(e) => {
            release_obj(object);
            e
        }
    }
}

extern "win64" fn LaySetTypography(this: u64, typography: u64, range: u64) -> u32 {
    if typography == 0 {
        return E_INVALIDARG;
    }
    addref_obj(typography);
    let mut o = Override::new(0, 0);
    o.typography = Some(typography);
    match push_override(this, range, o) {
        Ok(()) => S_OK,
        Err(e) => {
            release_obj(typography);
            e
        }
    }
}

extern "win64" fn LaySetLocaleName(this: u64, locale: *const u16, range: u64) -> u32 {
    if locale.is_null() {
        return E_INVALIDARG;
    }
    let Some(s) = wide_to_string(locale) else { return E_INVALIDARG };
    if s.is_empty() {
        return E_INVALIDARG;
    }
    let mut o = Override::new(0, 0);
    o.locale = Some(Arc::new(s));
    match push_override(this, range, o) {
        Ok(()) => S_OK,
        Err(e) => e,
    }
}

fn style_for_position(d: &LayoutData, pos: u32) -> Result<CharStyle, u32> {
    if pos as usize >= d.text.len() {
        return Err(E_INVALIDARG);
    }
    Ok(style_at(d, pos))
}

fn same_run<F: Fn(&CharStyle, &CharStyle) -> bool>(d: &LayoutData, pos: u32, same: F) -> (u32, u32) {
    if d.text.is_empty() {
        return (0, 0);
    }
    let p = pos.min(d.text.len() as u32 - 1);
    let here = style_at(d, p);
    let mut s = p;
    while s > 0 && same(&style_at(d, s - 1), &here) {
        s -= 1;
    }
    let mut e = p + 1;
    while e < d.text.len() as u32 && same(&style_at(d, e), &here) {
        e += 1;
    }
    (s, e - s)
}

fn write_range(range: *mut u32, start: u32, len: u32) {
    if !range.is_null() {
        put(range, start);
        // SAFETY: the caller's range.length is the next u32.
        unsafe { *range.add(1) = len };
    }
}

extern "win64" fn LayGetFontCollectionAt(this: u64, pos: u32, out: *mut u64, range: *mut u32) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let d = data::<LayoutData>(this);
    let st = match style_for_position(d, pos) {
        Ok(s) => s,
        Err(e) => return e,
    };
    put(out, collection(st.system.clone()));
    let (s, l) = same_run(d, pos, |a, b| Arc::ptr_eq(&a.system, &b.system));
    write_range(range, s, l);
    S_OK
}

extern "win64" fn LayGetFontFamilyNameLengthAt(this: u64, pos: u32, len: *mut u32, range: *mut u32) -> u32 {
    if len.is_null() {
        return E_INVALIDARG;
    }
    let d = data::<LayoutData>(this);
    let st = match style_for_position(d, pos) {
        Ok(s) => s,
        Err(e) => return e,
    };
    put(len, wide_bytes(&st.family).len() as u32);
    let (s, l) = same_run(d, pos, |a, b| a.family == b.family);
    write_range(range, s, l);
    S_OK
}

extern "win64" fn LayGetFontFamilyNameAt(this: u64, pos: u32, name: *mut u16, size: u32, range: *mut u32) -> u32 {
    let d = data::<LayoutData>(this);
    let st = match style_for_position(d, pos) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let hr = str_copy(&st.family, name, size);
    let (s, l) = same_run(d, pos, |a, b| a.family == b.family);
    write_range(range, s, l);
    hr
}

extern "win64" fn LayGetFontWeightAt(this: u64, pos: u32, out: *mut u32, range: *mut u32) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let d = data::<LayoutData>(this);
    let st = match style_for_position(d, pos) {
        Ok(s) => s,
        Err(e) => return e,
    };
    put(out, st.weight);
    let (s, l) = same_run(d, pos, |a, b| a.weight == b.weight);
    write_range(range, s, l);
    S_OK
}

extern "win64" fn LayGetFontStyleAt(this: u64, pos: u32, out: *mut u32, range: *mut u32) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let d = data::<LayoutData>(this);
    let st = match style_for_position(d, pos) {
        Ok(s) => s,
        Err(e) => return e,
    };
    put(out, st.style);
    let (s, l) = same_run(d, pos, |a, b| a.style == b.style);
    write_range(range, s, l);
    S_OK
}

extern "win64" fn LayGetFontStretchAt(this: u64, pos: u32, out: *mut u32, range: *mut u32) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let d = data::<LayoutData>(this);
    let st = match style_for_position(d, pos) {
        Ok(s) => s,
        Err(e) => return e,
    };
    put(out, st.stretch);
    let (s, l) = same_run(d, pos, |a, b| a.stretch == b.stretch);
    write_range(range, s, l);
    S_OK
}

extern "win64" fn LayGetFontSizeAt(this: u64, pos: u32, out: *mut u8, range: *mut u32) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let d = data::<LayoutData>(this);
    let st = match style_for_position(d, pos) {
        Ok(s) => s,
        Err(e) => return e,
    };
    // SAFETY: the caller's FLOAT output.
    unsafe { *(out as *mut f32) = st.size };
    let (s, l) = same_run(d, pos, |a, b| a.size == b.size);
    write_range(range, s, l);
    S_OK
}

extern "win64" fn LayGetUnderlineAt(this: u64, pos: u32, out: *mut u32, range: *mut u32) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let d = data::<LayoutData>(this);
    let st = match style_for_position(d, pos) {
        Ok(s) => s,
        Err(e) => return e,
    };
    put(out, st.underline as u32);
    let (s, l) = same_run(d, pos, |a, b| a.underline == b.underline);
    write_range(range, s, l);
    S_OK
}

extern "win64" fn LayGetStrikethroughAt(this: u64, pos: u32, out: *mut u32, range: *mut u32) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let d = data::<LayoutData>(this);
    let st = match style_for_position(d, pos) {
        Ok(s) => s,
        Err(e) => return e,
    };
    put(out, st.strikethrough as u32);
    let (s, l) = same_run(d, pos, |a, b| a.strikethrough == b.strikethrough);
    write_range(range, s, l);
    S_OK
}

extern "win64" fn LayGetDrawingEffectAt(this: u64, pos: u32, out: *mut u64, range: *mut u32) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let d = data::<LayoutData>(this);
    let st = match style_for_position(d, pos) {
        Ok(s) => s,
        Err(e) => return e,
    };
    addref_obj(st.drawing_effect);
    put(out, st.drawing_effect);
    let (s, l) = same_run(d, pos, |a, b| a.drawing_effect == b.drawing_effect);
    write_range(range, s, l);
    S_OK
}

extern "win64" fn LayGetInlineObjectAt(this: u64, pos: u32, out: *mut u64, range: *mut u32) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let d = data::<LayoutData>(this);
    let st = match style_for_position(d, pos) {
        Ok(s) => s,
        Err(e) => return e,
    };
    addref_obj(st.inline);
    put(out, st.inline);
    let (s, l) = same_run(d, pos, |a, b| a.inline == b.inline);
    write_range(range, s, l);
    S_OK
}

extern "win64" fn LayGetTypographyAt(this: u64, pos: u32, out: *mut u64, range: *mut u32) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let d = data::<LayoutData>(this);
    let st = match style_for_position(d, pos) {
        Ok(s) => s,
        Err(e) => return e,
    };
    addref_obj(st.typography);
    put(out, st.typography);
    let (s, l) = same_run(d, pos, |a, b| a.typography == b.typography);
    write_range(range, s, l);
    S_OK
}

extern "win64" fn LayGetLocaleNameLengthAt(this: u64, pos: u32, len: *mut u32, range: *mut u32) -> u32 {
    if len.is_null() {
        return E_INVALIDARG;
    }
    let d = data::<LayoutData>(this);
    let st = match style_for_position(d, pos) {
        Ok(s) => s,
        Err(e) => return e,
    };
    put(len, wide_bytes(&st.locale).len() as u32);
    let (s, l) = same_run(d, pos, |a, b| a.locale == b.locale);
    write_range(range, s, l);
    S_OK
}

extern "win64" fn LayGetLocaleNameAt(this: u64, pos: u32, name: *mut u16, size: u32, range: *mut u32) -> u32 {
    let d = data::<LayoutData>(this);
    let st = match style_for_position(d, pos) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let hr = str_copy(&st.locale, name, size);
    let (s, l) = same_run(d, pos, |a, b| a.locale == b.locale);
    write_range(range, s, l);
    hr
}

// Layout drawing.

extern "win64" fn lay_draw(this: u64, ctx: u64, renderer: u64, x_bits: u32, y_bits: u32) -> u32 {
    if renderer == 0 {
        return E_INVALIDARG;
    }
    let d = data::<LayoutData>(this);
    let bx = f32::from_bits(x_bits);
    let by = f32::from_bits(y_bits);
    let draw_glyph = unsafe { com_method(renderer, 6) };
    let draw_underline = unsafe { com_method(renderer, 7) };
    let draw_strike = unsafe { com_method(renderer, 8) };
    let draw_inline = unsafe { com_method(renderer, 9) };
    for line in &d.layout.lines {
        let ids = &line.first;
        let start = *ids;
        let clusters = &d.layout.clusters[start..start + line.count];
        let mut i = 0usize;
        while i < clusters.len() {
            let c = &clusters[i];
            if c.trimmed {
                i += 1;
                continue;
            }
            if c.inline_obj != 0 {
                // SAFETY: IDWriteTextRenderer::DrawInlineObject.
                unsafe {
                    renderer_call(
                        draw_inline,
                        renderer,
                        ctx,
                        bx + c.x,
                        by + line.y + line.baseline,
                        c.inline_obj,
                        0,
                        0,
                        c.drawing_effect,
                    );
                }
                i += 1;
                continue;
            }
            if c.is_newline || c.font.is_none() {
                i += 1;
                continue;
            }
            let mut j = i + 1;
            while j < clusters.len() {
                let n = &clusters[j];
                if n.trimmed || n.inline_obj != 0 || n.is_newline || n.font.is_none() {
                    break;
                }
                let same_font = match (&c.font, &n.font) {
                    (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                    _ => false,
                };
                if !same_font
                    || n.size != c.size
                    || n.drawing_effect != c.drawing_effect
                    || n.underline != c.underline
                    || n.strikethrough != c.strikethrough
                    || n.locale != c.locale
                {
                    break;
                }
                j += 1;
            }
            let run_len = j - i;
            let mut glyphs: Vec<u16> = Vec::with_capacity(run_len);
            let mut advances: Vec<f32> = Vec::with_capacity(run_len);
            let offsets: Vec<[f32; 2]> = alloc::vec![[0.0, 0.0]; run_len];
            let mut cmap: Vec<u16> = Vec::with_capacity(run_len);
            let run_start_pos = clusters[i].pos;
            let run_end_pos = clusters[j - 1].pos + clusters[j - 1].len as u32;
            for c2 in &clusters[i..j] {
                glyphs.push(c2.glyph);
                advances.push(c2.advance);
                cmap.push((c2.pos - run_start_pos) as u16);
            }
            let Some(font) = &clusters[i].font else {
                i = j;
                continue;
            };
            let fo = face(font.face.clone());
            let run = GlyphRunAbi {
                face: fo,
                em: clusters[i].size,
                count: run_len as u32,
                glyphs: glyphs.as_ptr(),
                advances: advances.as_ptr(),
                offsets: offsets.as_ptr(),
                sideways: 0,
                bidi: 0,
            };
            let locale_w: Vec<u16> = clusters[i].locale.encode_utf16().chain(core::iter::once(0)).collect();
            let desc = RunDescAbi {
                locale: locale_w.as_ptr(),
                string: unsafe { d.text.as_ptr().add(run_start_pos as usize) },
                len: run_end_pos - run_start_pos,
                pad: 0,
                clusters: cmap.as_ptr(),
                pos: run_start_pos,
                pad2: 0,
            };
            // SAFETY: IDWriteTextRenderer::DrawGlyphRun.
            unsafe {
                renderer_call(
                    draw_glyph,
                    renderer,
                    ctx,
                    bx + clusters[i].x,
                    by + line.y + line.baseline,
                    0,
                    &run as *const GlyphRunAbi as u64,
                    &desc as *const RunDescAbi as u64,
                    clusters[i].drawing_effect,
                );
            }
            release_obj(fo);

            // Underline / strikethrough for the same clusters.
            let font_ref = &clusters[i].font.as_ref().unwrap().face.face;
            let upem = font_ref.units_per_em as f32;
            if clusters[i].underline {
                let width: f32 = clusters[i..j].iter().map(|c2| c2.advance).sum();
                let (pos, thick) = font_ref.underline();
                draw_decoration(
                    draw_underline,
                    renderer,
                    ctx,
                    bx + clusters[i].x,
                    by + line.y + line.baseline,
                    width,
                    pos,
                    thick,
                    upem,
                    clusters[i].size,
                    locale_w.as_ptr(),
                    clusters[i].drawing_effect,
                    d.props.reading,
                    d.props.flow,
                    false,
                );
            }
            if clusters[i].strikethrough {
                let width: f32 = clusters[i..j].iter().map(|c2| c2.advance).sum();
                let (pos, thick) = font_ref.strikeout();
                draw_decoration(
                    draw_strike,
                    renderer,
                    ctx,
                    bx + clusters[i].x,
                    by + line.y + line.baseline,
                    width,
                    pos,
                    thick,
                    upem,
                    clusters[i].size,
                    locale_w.as_ptr(),
                    clusters[i].drawing_effect,
                    d.props.reading,
                    d.props.flow,
                    true,
                );
            }
            i = j;
        }
        if line.is_trimmed && d.props.trim_sign != 0 {
            // SAFETY: IDWriteTextRenderer::DrawInlineObject.
            unsafe {
                renderer_call(
                    draw_inline,
                    renderer,
                    ctx,
                    bx + line.ellipsis_x,
                    by + line.y + line.baseline,
                    d.props.trim_sign,
                    0,
                    0,
                    0,
                );
            }
        }
    }
    S_OK
}

#[allow(clippy::too_many_arguments)]
fn draw_decoration(
    func: u64,
    renderer: u64,
    ctx: u64,
    x: f32,
    y: f32,
    width: f32,
    pos: i16,
    thick: u16,
    upem: f32,
    size: f32,
    locale: *const u16,
    effect: u64,
    reading: u32,
    flow: u32,
    strike: bool,
) {
    let s = size / upem;
    let thickness = (thick as f32 * s).max(1.0 / 32.0);
    let offset = pos as f32 * s;
    if strike {
        #[repr(C)]
        struct Strike {
            width: f32,
            thickness: f32,
            offset: f32,
            reading: u32,
            flow: u32,
            pad: u32,
            locale: *const u16,
            measuring: u32,
            pad2: u32,
        }
        let d = Strike { width, thickness, offset, reading, flow, pad: 0, locale, measuring: 0, pad2: 0 };
        // SAFETY: IDWriteTextRenderer::DrawStrikethrough.
        unsafe {
            renderer_call(func, renderer, ctx, x, y, &d as *const Strike as u64, effect, 0, 0);
        }
    } else {
        #[repr(C)]
        struct Underline {
            width: f32,
            thickness: f32,
            offset: f32,
            run_height: f32,
            reading: u32,
            flow: u32,
            locale: *const u16,
            measuring: u32,
            pad2: u32,
        }
        let d = Underline { width, thickness, offset, run_height: 0.0, reading, flow, locale, measuring: 0, pad2: 0 };
        // SAFETY: IDWriteTextRenderer::DrawUnderline.
        unsafe {
            renderer_call(func, renderer, ctx, x, y, &d as *const Underline as u64, effect, 0, 0);
        }
    }
}

xmm_jmp! {
    LayDraw => lay_draw ["movd r9d, xmm3"];
}

// Layout metrics and hit testing.

extern "win64" fn LayGetLineMetrics(this: u64, metrics: *mut u8, max_count: u32, actual: *mut u32) -> u32 {
    let d = data::<LayoutData>(this);
    let n = d.layout.lines.len() as u32;
    if !actual.is_null() {
        put(actual, n);
    }
    if metrics.is_null() || max_count < n {
        return if metrics.is_null() && max_count == 0 { S_OK } else { E_NOT_SUFFICIENT_BUFFER };
    }
    for (i, l) in d.layout.lines.iter().enumerate() {
        let at = unsafe { metrics.add(i * 24) };
        put_u32(at, 0, l.length);
        put_u32(at, 4, l.trailing_ws);
        put_u32(at, 8, l.newline_len);
        put_f32(at, 12, l.height);
        put_f32(at, 16, l.baseline);
        put_i32(at, 20, l.is_trimmed as i32);
    }
    S_OK
}

extern "win64" fn LayGetMetrics(this: u64, metrics: *mut u8) -> u32 {
    if metrics.is_null() {
        return E_INVALIDARG;
    }
    let d = data::<LayoutData>(this);
    put_f32(metrics, 0, d.layout.left);
    put_f32(metrics, 4, d.layout.top);
    put_f32(metrics, 8, d.layout.width);
    put_f32(metrics, 12, d.layout.width_trailing);
    put_f32(metrics, 16, d.layout.height);
    put_f32(metrics, 20, d.max_width);
    put_f32(metrics, 24, d.max_height);
    put_u32(metrics, 28, 1);
    put_u32(metrics, 32, d.layout.lines.len() as u32);
    S_OK
}

extern "win64" fn LayGetOverhangMetrics(this: u64, out: *mut u8) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let d = data::<LayoutData>(this);
    let left = (-d.layout.left).max(0.0);
    let right = (d.layout.width - d.max_width).max(0.0);
    let top = (-d.layout.top).max(0.0);
    let bottom = (d.layout.height - d.max_height).max(0.0);
    put_f32(out, 0, left);
    put_f32(out, 4, top);
    put_f32(out, 8, right);
    put_f32(out, 12, bottom);
    S_OK
}

extern "win64" fn LayGetClusterMetrics(this: u64, metrics: *mut u8, max_count: u32, actual: *mut u32) -> u32 {
    let d = data::<LayoutData>(this);
    let clusters = &d.layout.clusters;
    let n = clusters.len() as u32;
    if !actual.is_null() {
        put(actual, n);
    }
    if metrics.is_null() || max_count < n {
        return if metrics.is_null() && max_count == 0 { S_OK } else { E_NOT_SUFFICIENT_BUFFER };
    }
    for (i, c) in clusters.iter().enumerate() {
        let at = unsafe { metrics.add(i * 8) };
        put_f32(at, 0, if c.trimmed { 0.0 } else { c.advance });
        // SAFETY: the caller's DWRITE_CLUSTER_METRICS.length is a u16.
        unsafe { core::ptr::write_unaligned(at as *mut u16, c.len) };
        let mut flags = 0u16;
        if c.can_wrap {
            flags |= 1;
        }
        if c.is_ws {
            flags |= 2;
        }
        if c.is_newline {
            flags |= 4;
        }
        unsafe { core::ptr::write_unaligned(at.add(6) as *mut u16, flags) };
    }
    S_OK
}

extern "win64" fn LayDetermineMinWidth(this: u64, out: *mut u8) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let d = data::<LayoutData>(this);
    let mut max_w = 0.0f32;
    let mut cur = 0.0f32;
    for c in &d.layout.clusters {
        if c.trimmed {
            continue;
        }
        if c.is_newline {
            max_w = max_w.max(cur);
            cur = 0.0;
        } else if c.is_ws {
            max_w = max_w.max(cur);
            cur = 0.0;
        } else {
            cur += c.advance;
            if c.can_wrap {
                max_w = max_w.max(cur);
                cur = 0.0;
            }
        }
    }
    max_w = max_w.max(cur);
    // SAFETY: the caller's FLOAT output.
    unsafe { *(out as *mut f32) = max_w };
    S_OK
}

fn write_hit(
    p: *mut u8,
    text_pos: u32,
    len: u32,
    left: f32,
    top: f32,
    width: f32,
    height: f32,
    bidi: u32,
    is_text: bool,
    is_trimmed: bool,
) {
    put_u32(p, 0, text_pos);
    put_u32(p, 4, len);
    put_f32(p, 8, left);
    put_f32(p, 12, top);
    put_f32(p, 16, width);
    put_f32(p, 20, height);
    put_u32(p, 24, bidi);
    put_i32(p, 28, is_text as i32);
    put_i32(p, 32, is_trimmed as i32);
}

fn line_at_y(d: &LayoutData, y: f32) -> usize {
    let lines = &d.layout.lines;
    if lines.is_empty() {
        return 0;
    }
    let mut idx = 0usize;
    for (i, l) in lines.iter().enumerate() {
        if y >= l.y {
            idx = i;
        }
    }
    idx
}

extern "win64" fn lay_hit_test_point(
    this: u64,
    x_bits: u32,
    y_bits: u32,
    is_trailing: *mut i32,
    is_inside: *mut i32,
    metrics: *mut u8,
) -> u32 {
    if is_trailing.is_null() || is_inside.is_null() || metrics.is_null() {
        return E_INVALIDARG;
    }
    let d = data::<LayoutData>(this);
    let x = f32::from_bits(x_bits);
    let y = f32::from_bits(y_bits);
    if d.layout.lines.is_empty() {
        put(is_trailing, 0);
        put(is_inside, 0);
        write_hit(metrics, 0, 0, 0.0, 0.0, 0.0, 0.0, 0, false, false);
        return S_OK;
    }
    let li = line_at_y(d, y);
    let line = &d.layout.lines[li];
    let clusters = &d.layout.clusters;
    let ids = &clusters[line.first..line.first + line.count];
    let mut trailing = false;
    let mut inside =
        x >= 0.0 && y >= 0.0 && x <= d.max_width && y <= d.max_height && y >= line.y && y <= line.y + line.height;
    let mut pos = line.start_pos;
    let mut len = 0u32;
    let mut left = line.x_off;
    let mut width = 0.0f32;
    let mut bidi = 0u32;
    let mut is_text = false;
    let mut trimmed = false;
    if ids.is_empty() {
        pos = line.start_pos;
        left = line.x_off;
        inside = inside && ids.is_empty();
    } else {
        let mut found = false;
        for c in ids {
            if c.trimmed {
                continue;
            }
            let cw = if c.is_newline { 0.0 } else { c.advance };
            if x < c.x + cw {
                pos = c.pos;
                len = c.len as u32;
                left = c.x;
                width = cw;
                bidi = 0;
                is_text = c.inline_obj == 0;
                trimmed = c.trimmed;
                trailing = x > c.x + cw * 0.5;
                found = true;
                break;
            }
            if c.inline_obj == 0 && !c.is_newline {
                pos = c.pos + c.len as u32;
                len = 0;
            }
            left = c.x;
            width = cw;
            is_text = false;
        }
        if !found {
            // Past the end of the line.
            if let Some(c) = ids.iter().rev().find(|c| !c.trimmed) {
                pos = c.pos + c.len as u32;
                left = c.x + c.advance;
            }
            width = 0.0;
            len = 0;
            trailing = true;
            is_text = false;
        }
    }
    put(is_trailing, trailing as i32);
    put(is_inside, inside as i32);
    write_hit(metrics, pos, len, left, line.y, width, line.height, bidi, is_text, trimmed);
    S_OK
}

xmm_jmp! {
    LayHitTestPoint => lay_hit_test_point ["movd edx, xmm1", "movd r8d, xmm2"];
}

extern "win64" fn LayHitTestTextPosition(
    this: u64,
    text_pos: u32,
    trailing_raw: u64,
    point_x: *mut u8,
    point_y: *mut u8,
    metrics: *mut u8,
) -> u32 {
    if point_x.is_null() || point_y.is_null() || metrics.is_null() {
        return E_INVALIDARG;
    }
    let d = data::<LayoutData>(this);
    let trailing = (trailing_raw & 0xffff_ffff) != 0;
    if d.text.is_empty() || d.layout.lines.is_empty() {
        // SAFETY: FLOAT outputs.
        unsafe {
            *(point_x as *mut f32) = 0.0;
            *(point_y as *mut f32) = 0.0;
        }
        write_hit(metrics, 0, 0, 0.0, 0.0, 0.0, 0.0, 0, false, false);
        return S_OK;
    }
    let pos = text_pos.min(d.text.len() as u32);
    let clusters = &d.layout.clusters;
    let mut target_line = 0usize;
    let mut target = None;
    for (li, l) in d.layout.lines.iter().enumerate() {
        let ids = &clusters[l.first..l.first + l.count];
        if ids.is_empty() {
            if pos >= l.start_pos && pos <= l.start_pos {
                target_line = li;
            }
            continue;
        }
        for c in ids {
            if pos >= c.pos && pos < c.pos + c.len as u32 {
                target_line = li;
                target = Some(c);
                break;
            }
        }
        if target.is_some() {
            break;
        }
        if pos == l.start_pos + l.length {
            target_line = li;
        }
    }
    let line = &d.layout.lines[target_line];
    let (px, py, left, width, cpos, clen, trimmed, is_text) = if let Some(c) = target {
        let left = c.x;
        let mut px = left;
        if trailing {
            px = left + c.advance;
        }
        (px, line.y + line.height, left, c.advance, c.pos, c.len as u32, c.trimmed, c.inline_obj == 0)
    } else {
        let end_x = line.x_off + line.width;
        (end_x, line.y + line.height, line.x_off + line.width, 0.0, pos, 0, line.is_trimmed, false)
    };
    // SAFETY: FLOAT outputs.
    unsafe {
        *(point_x as *mut f32) = px;
        *(point_y as *mut f32) = py;
    }
    write_hit(metrics, cpos, clen, left, line.y, width, line.height, 0, is_text && !trimmed, trimmed);
    S_OK
}

extern "win64" fn lay_hit_test_range(
    this: u64,
    text_pos: u32,
    text_len: u32,
    origin_x_bits: u32,
    origin_y_bits: u32,
    metrics: *mut u8,
    max_count: u32,
    actual: *mut u32,
) -> u32 {
    if actual.is_null() {
        return E_INVALIDARG;
    }
    let d = data::<LayoutData>(this);
    let ox = f32::from_bits(origin_x_bits);
    let oy = f32::from_bits(origin_y_bits);
    let end = text_pos.saturating_add(text_len);
    let clusters = &d.layout.clusters;
    let mut n = 0u32;
    for line in &d.layout.lines {
        for c in &clusters[line.first..line.first + line.count] {
            if c.trimmed {
                continue;
            }
            let cend = c.pos + c.len as u32;
            if cend <= text_pos || c.pos >= end {
                continue;
            }
            if n < max_count && !metrics.is_null() {
                let at = unsafe { metrics.add(n as usize * 36) };
                write_hit(
                    at,
                    c.pos,
                    c.len as u32,
                    ox + c.x,
                    oy + line.y,
                    c.advance,
                    line.height,
                    0,
                    c.inline_obj == 0,
                    false,
                );
            }
            n += 1;
        }
    }
    put(actual, n);
    if n > max_count {
        E_NOT_SUFFICIENT_BUFFER
    } else {
        S_OK
    }
}

xmm_jmp! {
    LayHitTestTextRange => lay_hit_test_range ["movd r9d, xmm3"];
}

static TEXT_LAYOUT_VT: Slots<67> = Slots([
    qi as *const (),
    add_ref as _,
    release::<LayoutData> as _,
    LaySetTextAlignment as _,
    LaySetParagraphAlignment as _,
    LaySetWordWrapping as _,
    LaySetReadingDirection as _,
    LaySetFlowDirection as _,
    LaySetIncrementalTabStop as _,
    LaySetTrimming as _,
    LaySetLineSpacing as _,
    LayGetTextAlignment as _,
    LayGetParagraphAlignment as _,
    LayGetWordWrapping as _,
    LayGetReadingDirection as _,
    LayGetFlowDirection as _,
    LayGetIncrementalTabStop as _,
    LayGetTrimming as _,
    LayGetLineSpacing as _,
    LayGetFontCollection as _,
    LayGetFontFamilyNameLength as _,
    LayGetFontFamilyName as _,
    LayGetFontWeight as _,
    LayGetFontStyle as _,
    LayGetFontStretch as _,
    LayGetFontSize as _,
    LayGetLocaleNameLength as _,
    LayGetLocaleName as _,
    LaySetMaxWidth as _,
    LaySetMaxHeight as _,
    LaySetFontCollection as _,
    LaySetFontFamilyName as _,
    LaySetFontWeight as _,
    LaySetFontStyle as _,
    LaySetFontStretch as _,
    LaySetFontSize as _,
    LaySetUnderline as _,
    LaySetStrikethrough as _,
    LaySetDrawingEffect as _,
    LaySetInlineObject as _,
    LaySetTypography as _,
    LaySetLocaleName as _,
    LayGetMaxWidth as _,
    LayGetMaxHeight as _,
    LayGetFontCollectionAt as _,
    LayGetFontFamilyNameLengthAt as _,
    LayGetFontFamilyNameAt as _,
    LayGetFontWeightAt as _,
    LayGetFontStyleAt as _,
    LayGetFontStretchAt as _,
    LayGetFontSizeAt as _,
    LayGetUnderlineAt as _,
    LayGetStrikethroughAt as _,
    LayGetDrawingEffectAt as _,
    LayGetInlineObjectAt as _,
    LayGetTypographyAt as _,
    LayGetLocaleNameLengthAt as _,
    LayGetLocaleNameAt as _,
    LayDraw as _,
    LayGetLineMetrics as _,
    LayGetMetrics as _,
    LayGetOverhangMetrics as _,
    LayGetClusterMetrics as _,
    LayDetermineMinWidth as _,
    LayHitTestPoint as _,
    LayHitTestTextPosition as _,
    LayHitTestTextRange as _,
]);
static TEXT_LAYOUT_IIDS: [Guid; 1] = [iids::TEXT_LAYOUT];

#[cfg(test)]
mod tests {
    use super::*;

    fn u16b(v: u16) -> [u8; 2] {
        v.to_be_bytes()
    }
    fn u32b(v: u32) -> [u8; 4] {
        v.to_be_bytes()
    }

    /// A minimal TrueType font with 128 glyphs, 2000 units/em, 1000-unit
    /// advances, ascent 1600 / descent 400 / gap 200 and cmap format 4
    /// mapping U+0020..U+007E to glyphs of the same number.
    fn synthetic_font() -> Arc<FontEntry> {
        let tables: Vec<([u8; 4], Vec<u8>)> = {
            let mut head = alloc::vec![0u8; 54];
            head[18..20].copy_from_slice(&u16b(2000));
            head[50..52].copy_from_slice(&u16b(0));
            let mut maxp = alloc::vec![0u8; 6];
            maxp[4..6].copy_from_slice(&u16b(128));
            let mut hhea = alloc::vec![0u8; 36];
            hhea[4..6].copy_from_slice(&u16b(1600));
            hhea[6..8].copy_from_slice(&(-400i16).to_be_bytes());
            hhea[8..10].copy_from_slice(&u16b(200));
            hhea[34..36].copy_from_slice(&u16b(128));
            let mut hmtx = Vec::new();
            for _ in 0..128 {
                hmtx.extend_from_slice(&u16b(1000));
                hmtx.extend_from_slice(&u16b(0));
            }
            let mut cmap = Vec::new();
            cmap.extend_from_slice(&u16b(0)); // version
            cmap.extend_from_slice(&u16b(1)); // numTables
            cmap.extend_from_slice(&u16b(3)); // platform
            cmap.extend_from_slice(&u16b(1)); // encoding
            cmap.extend_from_slice(&u32b(12)); // offset
            cmap.extend_from_slice(&u16b(4)); // format
            cmap.extend_from_slice(&u16b(32)); // length
            cmap.extend_from_slice(&u16b(0)); // language
            cmap.extend_from_slice(&u16b(4)); // segCountX2
            cmap.extend_from_slice(&u16b(0)); // searchRange
            cmap.extend_from_slice(&u16b(0));
            cmap.extend_from_slice(&u16b(0));
            cmap.extend_from_slice(&u16b(0x7E)); // endCode[0]
            cmap.extend_from_slice(&u16b(0xFFFF)); // endCode[1]
            cmap.extend_from_slice(&u16b(0)); // reservedPad
            cmap.extend_from_slice(&u16b(0x20)); // startCode[0]
            cmap.extend_from_slice(&u16b(0xFFFF)); // startCode[1]
            cmap.extend_from_slice(&u16b(0)); // idDelta[0]
            cmap.extend_from_slice(&u16b(1)); // idDelta[1]
            cmap.extend_from_slice(&u16b(0)); // idRangeOffset[0]
            cmap.extend_from_slice(&u16b(0)); // idRangeOffset[1]
            alloc::vec![(*b"cmap", cmap), (*b"head", head), (*b"hhea", hhea), (*b"hmtx", hmtx), (*b"maxp", maxp),]
        };
        let n = tables.len() as u16;
        let mut file = Vec::new();
        file.extend_from_slice(&u32b(0x0001_0000));
        file.extend_from_slice(&u16b(n));
        file.extend_from_slice(&u16b(16 * n));
        file.extend_from_slice(&u16b(0));
        file.extend_from_slice(&u16b(0));
        let mut off = 12 + 16 * n as usize;
        let mut data = Vec::new();
        for (tag, bytes) in &tables {
            file.extend_from_slice(tag);
            file.extend_from_slice(&u32b(0));
            file.extend_from_slice(&u32b(off as u32));
            file.extend_from_slice(&u32b(bytes.len() as u32));
            off += bytes.len();
            data.extend_from_slice(bytes);
        }
        file.extend_from_slice(&data);
        let bytes = Arc::new(file);
        let face = ttf::Face::parse(bytes.clone(), 0).expect("synthetic font parses");
        let file_data = Arc::new(FileData { bytes, local: None, custom: None });
        let face_data = Arc::new(FaceData { file: file_data, face, index: 0, simulations: 0 });
        Arc::new(FontEntry {
            face: face_data,
            family: 0,
            weight: 400,
            stretch: 5,
            style: 0,
            face_name: String::from("Regular"),
        })
    }

    fn synthetic_system() -> Arc<System> {
        Arc::new(System { families: alloc::vec![(String::from("Test"), alloc::vec![synthetic_font()])] })
    }

    fn base() -> BaseStyle {
        BaseStyle {
            system: synthetic_system(),
            family: Arc::new(String::from("Test")),
            weight: 400,
            style: 0,
            stretch: 5,
            size: 20.0,
            locale: Arc::new(String::from("en-us")),
        }
    }

    fn layout(text: &str, max_width: f32) -> u64 {
        let base = base();
        let props = FormatProps::new(base.size);
        let mut d = LayoutData {
            text: text.encode_utf16().collect(),
            base,
            props,
            overrides: Vec::new(),
            max_width,
            max_height: 200.0,
            layout: Computed {
                clusters: Vec::new(),
                lines: Vec::new(),
                width: 0.0,
                width_trailing: 0.0,
                height: 0.0,
                left: 0.0,
                top: 0.0,
            },
        };
        reflow(&mut d);
        new(&TEXT_LAYOUT_VT, "IDWriteTextLayout", &TEXT_LAYOUT_IIDS, d)
    }

    #[test]
    fn wraps_words_and_reports_metrics() {
        let obj = layout("ab cd", 25.0);
        let mut m = [0u8; 36];
        assert_eq!(LayGetMetrics(obj, m.as_mut_ptr()), S_OK);
        assert_eq!(f32_at(m.as_ptr(), 0), 0.0); // left
        assert_eq!(f32_at(m.as_ptr(), 8), 20.0); // width (excludes trailing space)
        assert_eq!(f32_at(m.as_ptr(), 12), 30.0); // width including trailing
        assert_eq!(f32_at(m.as_ptr(), 16), 44.0); // 2 lines * (16+4+2)
        assert_eq!(read_u32_at(m.as_ptr(), 32), 2); // lineCount
        let mut lines = [0u8; 48];
        let mut actual = 0u32;
        assert_eq!(LayGetLineMetrics(obj, lines.as_mut_ptr(), 2, &mut actual), S_OK);
        assert_eq!(actual, 2);
        assert_eq!(read_u32_at(lines.as_ptr(), 0), 3); // "ab " length
        assert_eq!(read_u32_at(lines.as_ptr(), 4), 1); // trailing whitespace
        assert_eq!(read_u32_at(lines.as_off(24), 0), 2); // "cd"
        assert_eq!(f32_at(lines.as_ptr(), 12), 22.0);
        // Hit test at the start of the second line.
        let mut trailing = 0i32;
        let mut inside = 0i32;
        let mut hit = [0u8; 36];
        assert_eq!(
            lay_hit_test_point(obj, 5.0f32.to_bits(), 30.0f32.to_bits(), &mut trailing, &mut inside, hit.as_mut_ptr()),
            S_OK
        );
        assert_eq!(read_u32_at(hit.as_ptr(), 0), 3); // text position of 'c'
        assert_eq!(read_u32_at(hit.as_ptr(), 4), 1); // length 1
        assert_eq!(f32_at(hit.as_ptr(), 8), 0.0);
        assert_eq!(f32_at(hit.as_ptr(), 12), 22.0);
        assert_eq!(trailing, 0);
        assert_eq!(inside, 1);
        // Text position at the trailing edge of 'a' moves one advance.
        let mut px = [0u8; 4];
        let mut py = [0u8; 4];
        let mut h2 = [0u8; 36];
        assert_eq!(LayHitTestTextPosition(obj, 0, 1, px.as_mut_ptr(), py.as_mut_ptr(), h2.as_mut_ptr()), S_OK);
        assert_eq!(f32_at(px.as_ptr(), 0), 10.0);
        assert_eq!(f32_at(py.as_ptr(), 0), 22.0);
        assert_eq!(read_u32_at(h2.as_ptr(), 0), 0);
        release::<LayoutData>(obj);
    }

    #[test]
    fn draw_reports_glyph_runs_to_the_renderer() {
        use core::sync::atomic::{AtomicU32, Ordering};
        static CALLS: AtomicU32 = AtomicU32::new(0);
        static GLYPHS: AtomicU32 = AtomicU32::new(0);
        static FIRST_X: AtomicU32 = AtomicU32::new(0);
        static LAST_X: AtomicU32 = AtomicU32::new(0);
        static LAST_Y: AtomicU32 = AtomicU32::new(0);
        extern "win64" fn stub() -> u32 {
            0
        }
        extern "win64" fn draw_run(
            _this: u64,
            _ctx: u64,
            x: f32,
            y: f32,
            _mode: u32,
            run: *const GlyphRunAbi,
            desc: *const RunDescAbi,
            _effect: u64,
        ) -> u32 {
            assert!(!run.is_null() && !desc.is_null());
            // SAFETY: the layout passes live pointers for the duration of the call.
            let (count, first) = unsafe { ((*run).count, *(*run).glyphs) };
            if CALLS.fetch_add(1, Ordering::Relaxed) == 0 {
                FIRST_X.store(x.to_bits(), Ordering::Relaxed);
            }
            GLYPHS.fetch_add(count, Ordering::Relaxed);
            LAST_X.store(x.to_bits(), Ordering::Relaxed);
            LAST_Y.store(y.to_bits(), Ordering::Relaxed);
            let _ = first;
            0
        }
        // Slots 0-5, 7-9 are not called by this test; slot 6 is DrawGlyphRun.
        let mut vt = [stub as usize as u64; 10];
        vt[6] = draw_run as usize as u64;
        #[repr(C)]
        struct FakeRenderer {
            vtbl: *const u64,
        }
        CALLS.store(0, Ordering::Relaxed);
        GLYPHS.store(0, Ordering::Relaxed);
        let renderer = FakeRenderer { vtbl: vt.as_ptr() };
        let obj = layout("ab cd", 25.0);
        assert_eq!(
            lay_draw(obj, 7, &renderer as *const FakeRenderer as u64, (100.0f32).to_bits(), (50.0f32).to_bits()),
            S_OK
        );
        assert_eq!(CALLS.load(Ordering::Relaxed), 2);
        assert_eq!(GLYPHS.load(Ordering::Relaxed), 5);
        assert_eq!(f32::from_bits(FIRST_X.load(Ordering::Relaxed)), 100.0);
        assert_eq!(f32::from_bits(LAST_X.load(Ordering::Relaxed)), 100.0);
        // Second line baseline: 50 + 22 + ascent (1600/2000*20 = 16) = 88.
        assert_eq!(f32::from_bits(LAST_Y.load(Ordering::Relaxed)), 88.0);
        release::<LayoutData>(obj);
    }

    #[test]
    fn newline_and_trimming() {
        let obj = layout("a\nb", 100.0);
        let mut m = [0u8; 36];
        assert_eq!(LayGetMetrics(obj, m.as_mut_ptr()), S_OK);
        assert_eq!(read_u32_at(m.as_ptr(), 32), 2);
        let mut lines = [0u8; 48];
        let mut actual = 0u32;
        assert_eq!(LayGetLineMetrics(obj, lines.as_mut_ptr(), 2, &mut actual), S_OK);
        assert_eq!(read_u32_at(lines.as_ptr(), 0), 2); // "a\n"
        assert_eq!(read_u32_at(lines.as_ptr(), 8), 1); // newline length
        assert_eq!(read_u32_at(lines.as_off(24), 0), 1); // "b"
        release::<LayoutData>(obj);

        // A no-wrap line trimmed to fit with character granularity.
        let obj = layout("abcd", 25.0);
        assert_eq!(LaySetWordWrapping(obj, 1), S_OK); // NO_WRAP
        let trim = [1u32.to_le_bytes(), [0u8; 4], [0u8; 4]].concat();
        assert_eq!(LaySetTrimming(obj, trim.as_ptr(), 0), S_OK);
        let mut m = [0u8; 36];
        assert_eq!(LayGetMetrics(obj, m.as_mut_ptr()), S_OK);
        assert_eq!(f32_at(m.as_ptr(), 8), 20.0); // two 10px clusters kept
        let mut line = [0u8; 24];
        let mut actual = 0u32;
        assert_eq!(LayGetLineMetrics(obj, line.as_mut_ptr(), 1, &mut actual), S_OK);
        assert_eq!(read_u32_at(line.as_ptr(), 0), 4);
        assert_eq!(read_u32_at(line.as_ptr(), 20), 1); // isTrimmed
        release::<LayoutData>(obj);
    }

    trait AsOff {
        fn as_off(&self, off: usize) -> *const u8;
    }
    impl AsOff for [u8; 48] {
        fn as_off(&self, off: usize) -> *const u8 {
            unsafe { self.as_ptr().add(off) }
        }
    }
}
