//! Synthetic 7z archives built in tests (no network or external tools):
//! Copy and LZMA coders, folder CRC, substreams with per-file CRCs, and a
//! self-extractor prefix that crosses the signature search buffer.

use fernt_7z::{crc32, extract, find, list, Error, Sink};

fn num(out: &mut Vec<u8>, v: u64) {
    let mut n = 0usize;
    while n < 8 && v >= (1u64 << (7 + 7 * n)) {
        n += 1;
    }
    if n == 8 {
        out.push(0xFF);
        out.extend_from_slice(&v.to_le_bytes());
        return;
    }
    if n == 0 {
        out.push(v as u8);
        return;
    }
    let first = (v >> (8 * n)) as u8;
    let mask = 0xFFu8 << (8 - n);
    out.push(mask | first);
    for i in 0..n {
        out.push((v >> (8 * i)) as u8);
    }
}

fn coder(out: &mut Vec<u8>, method: &[u8], props: Option<&[u8]>) {
    num(out, 1);
    let mut flag = method.len() as u8;
    if props.is_some() {
        flag |= 0x20;
    }
    out.push(flag);
    out.extend_from_slice(method);
    if let Some(p) = props {
        num(out, p.len() as u64);
        out.extend_from_slice(p);
    }
}

fn names_property(out: &mut Vec<u8>, names: &[&str]) {
    let mut data = vec![0u8];
    for name in names {
        for u in name.encode_utf16() {
            data.extend_from_slice(&u.to_le_bytes());
        }
        data.extend_from_slice(&[0, 0]);
    }
    out.push(0x11);
    num(out, data.len() as u64);
    out.extend_from_slice(&data);
}

fn wrap(packed: &[u8], header: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C]);
    out.extend_from_slice(&[0, 4]);
    let mut rest = [0u8; 20];
    rest[..8].copy_from_slice(&(packed.len() as u64).to_le_bytes());
    rest[8..16].copy_from_slice(&(header.len() as u64).to_le_bytes());
    rest[16..20].copy_from_slice(&crc32(header).to_le_bytes());
    out.extend_from_slice(&crc32(&rest).to_le_bytes());
    out.extend_from_slice(&rest);
    out.extend_from_slice(packed);
    out.extend_from_slice(header);
    out
}

fn single_archive(
    method: &[u8],
    props: Option<&[u8]>,
    packed: &[u8],
    unpack_size: u64,
    name: &str,
    crc: u32,
    with_substreams: bool,
) -> Vec<u8> {
    let mut h = Vec::new();
    h.push(0x01);
    h.push(0x04);
    h.push(0x06);
    num(&mut h, 0);
    num(&mut h, 1);
    h.push(0x09);
    num(&mut h, packed.len() as u64);
    h.push(0x00);
    h.push(0x07);
    h.push(0x0B);
    num(&mut h, 1);
    h.push(0x00);
    coder(&mut h, method, props);
    h.push(0x0C);
    num(&mut h, unpack_size);
    h.push(0x0A);
    h.push(0x01);
    h.extend_from_slice(&crc.to_le_bytes());
    h.push(0x00);
    if with_substreams {
        h.push(0x08);
        h.push(0x00);
    }
    h.push(0x00);
    h.push(0x05);
    num(&mut h, 1);
    names_property(&mut h, &[name]);
    h.push(0x00);
    h.push(0x00);
    wrap(packed, &h)
}

fn copy_two_files(files: &[(&str, &[u8])], bad_crc: bool) -> (Vec<u8>, u32) {
    let mut packed = Vec::new();
    for (_, data) in files {
        packed.extend_from_slice(data);
    }
    let first_crc = crc32(files[0].1);
    let second_crc = crc32(files[1].1) ^ u32::from(bad_crc);
    let mut h = Vec::new();
    h.push(0x01);
    h.push(0x04);
    h.push(0x06);
    num(&mut h, 0);
    num(&mut h, 1);
    h.push(0x09);
    num(&mut h, packed.len() as u64);
    h.push(0x00);
    h.push(0x07);
    h.push(0x0B);
    num(&mut h, 1);
    h.push(0x00);
    coder(&mut h, &[0x00], None);
    h.push(0x0C);
    num(&mut h, packed.len() as u64);
    h.push(0x00);
    h.push(0x08);
    h.push(0x0D);
    num(&mut h, 2);
    h.push(0x09);
    num(&mut h, files[0].1.len() as u64);
    h.push(0x0A);
    h.push(0x01);
    h.extend_from_slice(&first_crc.to_le_bytes());
    h.extend_from_slice(&second_crc.to_le_bytes());
    h.push(0x00);
    h.push(0x00);
    h.push(0x05);
    num(&mut h, 2);
    names_property(&mut h, &[files[0].0, files[1].0]);
    h.push(0x00);
    h.push(0x00);
    (wrap(&packed, &h), second_crc)
}

struct Collect {
    files: Vec<(String, Vec<u8>)>,
    current: Option<(String, Vec<u8>)>,
    dirs: Vec<String>,
    total: u64,
}

impl Sink for Collect {
    fn dir(&mut self, path: &str) -> fernt_7z::Result<()> {
        self.dirs.push(path.to_string());
        Ok(())
    }
    fn file_start(&mut self, path: &str, size: u64) -> fernt_7z::Result<()> {
        assert!(self.current.is_none());
        let mut data = Vec::new();
        data.reserve(size as usize);
        self.current = Some((path.to_string(), data));
        Ok(())
    }
    fn file_data(&mut self, data: &[u8]) -> fernt_7z::Result<()> {
        self.current.as_mut().unwrap().1.extend_from_slice(data);
        Ok(())
    }
    fn file_end(&mut self) -> fernt_7z::Result<()> {
        let (path, data) = self.current.take().unwrap();
        self.total += data.len() as u64;
        self.files.push((path, data));
        Ok(())
    }
}

#[test]
fn extracts_copy_and_lzma_folders() {
    let payload = b"copy payload\n".repeat(40);
    let archive = single_archive(&[0x00], None, &payload, payload.len() as u64, "dir/copy.txt", crc32(&payload), false);
    let entries = list(archive.clone(), 0).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].path, "dir/copy.txt");
    assert!(!entries[0].dir);
    assert_eq!(entries[0].size, payload.len() as u64);
    let mut sink = Collect { files: Vec::new(), current: None, dirs: Vec::new(), total: 0 };
    assert_eq!(extract(archive, 0, &mut sink).unwrap(), payload.len() as u64);
    assert_eq!(sink.files[0].0, "dir/copy.txt");
    assert_eq!(sink.files[0].1, payload);

    let fixture = include_bytes!("fixtures/lzma_text.lzma");
    let expected = include_bytes!("fixtures/lzma_text.txt");
    let archive = single_archive(
        &[0x03, 0x01, 0x01],
        Some(&fixture[..5]),
        &fixture[13..],
        expected.len() as u64,
        "text.txt",
        crc32(expected),
        false,
    );
    let mut sink = Collect { files: Vec::new(), current: None, dirs: Vec::new(), total: 0 };
    assert_eq!(extract(archive, 0, &mut sink).unwrap(), expected.len() as u64);
    assert_eq!(sink.files[0].1, expected);
}

#[test]
fn checks_folder_and_substream_crcs() {
    let payload = b"checked bytes";
    let bad = single_archive(&[0x00], None, payload, payload.len() as u64, "a.bin", crc32(payload) ^ 1, false);
    let mut sink = Collect { files: Vec::new(), current: None, dirs: Vec::new(), total: 0 };
    assert_eq!(extract(bad, 0, &mut sink), Err(Error::Crc));

    // SubStreamsInfo present with no digest property: the single-stream
    // folder CRC must still reach the substream and be checked.
    let bad = single_archive(&[0x00], None, payload, payload.len() as u64, "a.bin", crc32(payload) ^ 1, true);
    let mut sink = Collect { files: Vec::new(), current: None, dirs: Vec::new(), total: 0 };
    assert_eq!(extract(bad, 0, &mut sink), Err(Error::Crc));

    let a = b"first file data";
    let b = b"second file data with more bytes";
    let (archive, _) = copy_two_files(&[("dir/a.txt", a), ("dir/b.txt", b)], false);
    let mut sink = Collect { files: Vec::new(), current: None, dirs: Vec::new(), total: 0 };
    let total = extract(archive, 0, &mut sink).unwrap();
    assert_eq!(total, (a.len() + b.len()) as u64);
    assert_eq!(sink.files[0].0, "dir/a.txt");
    assert_eq!(sink.files[0].1, a);
    assert_eq!(sink.files[1].0, "dir/b.txt");
    assert_eq!(sink.files[1].1, b);

    let (bad, _) = copy_two_files(&[("dir/a.txt", a), ("dir/b.txt", b)], true);
    let mut sink = Collect { files: Vec::new(), current: None, dirs: Vec::new(), total: 0 };
    assert_eq!(extract(bad, 0, &mut sink), Err(Error::Crc));
    assert_eq!(sink.files.len(), 1, "the failing second file must not be committed");
}

#[test]
fn find_handles_a_prefix_longer_than_the_search_buffer() {
    let payload = b"stub archive payload";
    let archive = single_archive(&[0x00], None, payload, payload.len() as u64, "p.txt", crc32(payload), false);
    let prefix_len = 64 * 1024 - 3;
    let mut exe = vec![0xAAu8; prefix_len];
    exe.extend_from_slice(&archive);
    let mut source = exe;
    let base = find(&mut source, 1 << 20).unwrap();
    assert_eq!(base as usize, prefix_len);
    let mut sink = Collect { files: Vec::new(), current: None, dirs: Vec::new(), total: 0 };
    assert_eq!(extract(source, base, &mut sink).unwrap(), payload.len() as u64);
    assert_eq!(sink.files[0].1, payload);
    assert!(find(&mut vec![0u8; 100], 100).is_err());
}
