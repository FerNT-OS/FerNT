//! PlaySound / sndPlaySound: WAV file, memory and resource playback through
//! the kernel audio output. Only PCM WAV images (including extensible PCM)
//! are accepted; other formats fail as unsupported, as on a device with no
//! codec for them.

use super::*;
use alloc::sync::Arc;
use core::sync::atomic::AtomicBool;
use core::sync::atomic::Ordering;

const SND_ASYNC: u32 = 0x0001;
const SND_MEMORY: u32 = 0x0004;
const SND_LOOP: u32 = 0x0008;
const SND_NOSTOP: u32 = 0x0010;
const SND_PURGE: u32 = 0x0040;
const SND_RESOURCE: u32 = 0x0004_0004;

pub(super) struct WavSound {
    pub(super) format: Format,
    pub(super) data: Vec<u8>,
}

/// Reads a PCM RIFF/WAVE image: 8 or 16-bit mono/stereo at 4-192 kHz. Both
/// regular WAVE_FORMAT_PCM and WAVE_FORMAT_EXTENSIBLE with a PCM subformat
/// are accepted; chunks may appear in any order before the data chunk.
pub(super) fn parse_wav(bytes: &[u8]) -> Option<WavSound> {
    if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return None;
    }
    let mut at = 12usize;
    let mut format: Option<Format> = None;
    let mut data: Option<Vec<u8>> = None;
    while at.checked_add(8)? <= bytes.len() {
        let id = &bytes[at..at + 4];
        let size = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().ok()?) as usize;
        at += 8;
        let end = at.checked_add(size)?;
        if end > bytes.len() {
            return None;
        }
        let body = &bytes[at..end];
        if id == b"fmt " {
            if size < 16 {
                return None;
            }
            let mut tag = u16::from_le_bytes([body[0], body[1]]);
            if tag == 0xFFFE {
                if size < 40 || u16::from_le_bytes([body[24], body[25]]) != 1 {
                    return None;
                }
                tag = 1;
            }
            if tag != 1 {
                return None;
            }
            let channels = u16::from_le_bytes([body[2], body[3]]) as u32;
            let rate = u32::from_le_bytes(body[4..8].try_into().ok()?) as u64;
            let align = u16::from_le_bytes([body[12], body[13]]) as u32;
            let bits = u16::from_le_bytes([body[14], body[15]]) as u32;
            let ok = (channels == 1 || channels == 2)
                && (bits == 8 || bits == 16)
                && (4_000..=192_000).contains(&rate)
                && align == channels * bits / 8;
            if !ok {
                return None;
            }
            format = Some(Format { channels, bits, rate });
        } else if id == b"data" {
            data = Some(body.to_vec());
        }
        at = end.checked_add(size & 1)?;
        if format.is_some() && data.is_some() {
            break;
        }
    }
    Some(WavSound { format: format?, data: data? })
}

static ACTIVE: Mutex<Option<Arc<AtomicBool>>> = Mutex::new(None);

fn audio_available() -> bool {
    sound_card().is_some() || os_std::fs::metadata("/Device/audio").is_ok()
}

fn stop_active() {
    let active = ACTIVE.lock().unwrap().take();
    if let Some(cancel) = active {
        cancel.store(true, Ordering::Release);
    }
}

fn is_playing() -> bool {
    ACTIVE.lock().unwrap().is_some()
}

fn clear_active(cancel: &Arc<AtomicBool>) {
    let mut slot = ACTIVE.lock().unwrap();
    if slot.as_ref().is_some_and(|current| Arc::ptr_eq(current, cancel)) {
        *slot = None;
    }
}

fn play_blocking(sound: &WavSound, cancel: &AtomicBool, loops: bool) -> bool {
    use os_std::io::Write;
    let fb = sound.format.frame_bytes() as usize;
    if fb == 0 {
        return false;
    }
    let frames_in = sound.data.len() / fb;
    if frames_in == 0 {
        return false;
    }
    let frames_out = (frames_in as u64 * DEVICE_RATE / sound.format.rate) as usize;
    if frames_out == 0 {
        return false;
    }
    let Ok(mut file) = os_std::fs::OpenOptions::new().write(true).open("/Device/audio") else {
        return false;
    };
    let mut started = false;
    loop {
        let mut done = 0usize;
        while done < frames_out {
            if cancel.load(Ordering::Acquire) {
                return started;
            }
            let n = (frames_out - done).min(CHUNK_FRAMES);
            let mut pcm = Vec::with_capacity(n * 4);
            convert(&sound.format, &sound.data, done as u64, n, &mut pcm);
            if file.write_all(&pcm).is_err() {
                return started;
            }
            done += n;
            started = true;
        }
        if !loops {
            break;
        }
        if cancel.load(Ordering::Acquire) {
            break;
        }
    }
    started
}

fn play_async(sound: WavSound, loops: bool) -> bool {
    let cancel = Arc::new(AtomicBool::new(false));
    let worker_cancel = cancel.clone();
    *ACTIVE.lock().unwrap() = Some(cancel.clone());
    let spawned = os_std::thread::Builder::new()
        .stack_size(64 << 10)
        .spawn(move || {
            let _ = play_blocking(&sound, &worker_cancel, loops);
            clear_active(&worker_cancel);
        })
        .is_ok();
    if !spawned {
        clear_active(&cancel);
    }
    spawned
}

fn load_resource(module: u64, name: u64) -> Option<Vec<u8>> {
    if name == 0 || name >= 0x10000 {
        return None;
    }
    // WAVE resources are usually type 0x73 (RT_WAVE) and occasionally
    // RT_RCDATA in older applications.
    crate::loader::numeric_resource(module, 0x73, name)
        .or_else(|_| crate::loader::numeric_resource(module, 10, name))
        .ok()
}

pub(super) fn play_sound_w(sound: *const u16, module: u64, flags: u32) -> i32 {
    if sound.is_null() || flags & SND_PURGE != 0 {
        stop_active();
        return 1;
    }
    if flags & SND_LOOP != 0 && flags & SND_ASYNC == 0 {
        return 0;
    }
    if flags & SND_NOSTOP != 0 && is_playing() {
        return 0;
    }
    let bytes: Vec<u8> = if flags & SND_RESOURCE != 0 {
        let Some(b) = load_resource(module, sound as u64) else { return 0 };
        b
    } else if flags & SND_MEMORY != 0 {
        let p = sound as *const u8;
        // SAFETY: SND_MEMORY names a RIFF/WAVE image; its header carries the
        // bounded image length.
        let header = unsafe { core::slice::from_raw_parts(p, 12) };
        if &header[0..4] != b"RIFF" || &header[8..12] != b"WAVE" {
            return 0;
        }
        let riff = u32::from_le_bytes(header[4..8].try_into().unwrap_or([0; 4])) as usize;
        let Some(total) = riff.checked_add(8).filter(|&n| n >= 12 && n <= 64 * 1024 * 1024) else {
            return 0;
        };
        // SAFETY: the caller keeps the bounded memory WAV image valid.
        unsafe { core::slice::from_raw_parts(p, total) }.to_vec()
    } else {
        // SAFETY: a NUL-terminated file name or alias.
        let Some(win) = (unsafe { crate::path::wide_to_string(sound) }) else { return 0 };
        if win.is_empty() {
            return 0;
        }
        let Ok(path) = crate::path::to_fernt(&win, &crate::kernel32::cwd_win()) else { return 0 };
        match os_std::fs::read(&path) {
            Ok(b) => b,
            Err(_) => return 0,
        }
    };
    let Some(sound) = parse_wav(&bytes) else { return 0 };
    if !audio_available() {
        return 0;
    }
    let want_async = flags & SND_ASYNC != 0;
    let loops = flags & SND_LOOP != 0;
    if want_async {
        stop_active();
        play_async(sound, loops) as i32
    } else {
        stop_active();
        let cancel = Arc::new(AtomicBool::new(false));
        *ACTIVE.lock().unwrap() = Some(cancel.clone());
        let ok = play_blocking(&sound, &cancel, false);
        clear_active(&cancel);
        ok as i32
    }
}

pub(super) fn play_sound_a(sound: *const u8, module: u64, flags: u32) -> i32 {
    if sound.is_null() || flags & (SND_PURGE | SND_MEMORY | SND_RESOURCE) != 0 {
        return play_sound_w(sound as *const u16, module, flags);
    }
    // SAFETY: a NUL-terminated ANSI file name.
    let Some(s) = (unsafe { crate::path::ansi_to_string(sound) }) else { return 0 };
    let units: Vec<u16> = s.encode_utf16().chain(core::iter::once(0)).collect();
    play_sound_w(units.as_ptr(), module, flags)
}

pub(super) fn snd_play_sound_w(sound: *const u16, flags: u32) -> i32 {
    play_sound_w(sound, 0, flags & !SND_RESOURCE)
}

pub(super) fn snd_play_sound_a(sound: *const u8, flags: u32) -> i32 {
    if sound.is_null() || flags & SND_PURGE != 0 || flags & SND_MEMORY != 0 {
        return play_sound_w(sound as *const u16, 0, flags);
    }
    // SAFETY: a NUL-terminated ANSI file name.
    let Some(s) = (unsafe { crate::path::ansi_to_string(sound) }) else { return 0 };
    let units: Vec<u16> = s.encode_utf16().chain(core::iter::once(0)).collect();
    play_sound_w(units.as_ptr(), 0, flags)
}
