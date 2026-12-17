//! Byte-oriented I/O: the [`Read`], [`Write`] and [`Seek`] traits, standard
//! output and error.

use crate::error::{Error, ErrorKind, Result};
use crate::sys;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

pub trait Read {
    /// Reads some bytes into `buf`, returning how many (0 = end of data).
    fn read(&mut self, buf: &mut [u8]) -> Result<usize>;

    /// Fills `buf` completely or fails with `UnexpectedEof`.
    fn read_exact(&mut self, mut buf: &mut [u8]) -> Result<()> {
        while !buf.is_empty() {
            match self.read(buf)? {
                0 => return Err(Error::new(ErrorKind::UnexpectedEof, "failed to fill whole buffer")),
                n => buf = &mut buf[n..],
            }
        }
        Ok(())
    }

    /// Appends everything up to the end of the data to `buf`.
    fn read_to_end(&mut self, buf: &mut Vec<u8>) -> Result<usize> {
        let start = buf.len();
        let mut chunk = 8 * 1024;
        loop {
            let len = buf.len();
            buf.resize(len + chunk, 0);
            match self.read(&mut buf[len..]) {
                Ok(n) => {
                    // Restore the logical length before rejecting an invalid count.
                    buf.truncate(len + if n <= chunk { n } else { 0 });
                    assert!(n <= chunk, "Read::read returned more bytes than the buffer");
                    if n == 0 {
                        return Ok(len - start);
                    }
                    if n == chunk && chunk < 1024 * 1024 {
                        chunk *= 2;
                    }
                }
                Err(e) => {
                    buf.truncate(len);
                    return Err(e);
                }
            }
        }
    }

    /// Appends everything up to the end of the data, which must be UTF-8.
    fn read_to_string(&mut self, buf: &mut String) -> Result<usize> {
        let mut bytes = Vec::new();
        let n = self.read_to_end(&mut bytes)?;
        let s = core::str::from_utf8(&bytes)
            .map_err(|_| Error::new(ErrorKind::InvalidData, "stream did not contain valid UTF-8"))?;
        buf.push_str(s);
        Ok(n)
    }
}

impl Read for &[u8] {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let n = buf.len().min(self.len());
        buf[..n].copy_from_slice(&self[..n]);
        *self = &self[n..];
        Ok(n)
    }
}

/// Reading through an internal buffer, line by line.
pub trait BufRead: Read {
    /// The buffered bytes; reads more from the source only when the buffer
    /// is empty.
    fn fill_buf(&mut self) -> Result<&[u8]>;

    /// Marks `n` bytes returned by [`fill_buf`](BufRead::fill_buf) as used.
    fn consume(&mut self, n: usize);

    /// Appends data up to and including `byte`, or up to the end of the
    /// data, to `buf`; returns how many bytes were appended.
    fn read_until(&mut self, byte: u8, buf: &mut Vec<u8>) -> Result<usize> {
        let start = buf.len();
        loop {
            let available = self.fill_buf()?;
            if available.is_empty() {
                return Ok(buf.len() - start);
            }
            if let Some(i) = available.iter().position(|&b| b == byte) {
                buf.extend_from_slice(&available[..=i]);
                self.consume(i + 1);
                return Ok(buf.len() - start);
            }
            buf.extend_from_slice(available);
            let n = available.len();
            self.consume(n);
        }
    }

    /// Appends one line (`\n` included) to `line`; returns the byte count.
    /// Fails with [`ErrorKind::InvalidData`] if the line is not UTF-8.
    fn read_line(&mut self, line: &mut String) -> Result<usize> {
        let mut bytes = Vec::new();
        let n = self.read_until(b'\n', &mut bytes)?;
        let text = core::str::from_utf8(&bytes)
            .map_err(|_| Error::new(ErrorKind::InvalidData, "stream did not contain valid UTF-8"))?;
        line.push_str(text);
        Ok(n)
    }
}

impl BufRead for &[u8] {
    fn fill_buf(&mut self) -> Result<&[u8]> {
        Ok(*self)
    }

    fn consume(&mut self, n: usize) {
        *self = &self[n.min(self.len())..];
    }
}

/// A [`Read`] source with an internal buffer, so small reads and line
/// reads do not cost one system call per byte.
pub struct BufReader<R> {
    inner: R,
    buf: Vec<u8>,
    pos: usize,
    cap: usize,
}

impl<R: Read> BufReader<R> {
    pub fn new(inner: R) -> BufReader<R> {
        BufReader::with_capacity(8 * 1024, inner)
    }

    pub fn with_capacity(capacity: usize, inner: R) -> BufReader<R> {
        BufReader { inner, buf: alloc::vec![0; capacity.max(1)], pos: 0, cap: 0 }
    }

    pub fn into_inner(self) -> R {
        self.inner
    }

    /// The bytes read ahead but not consumed yet.
    pub fn buffer(&self) -> &[u8] {
        &self.buf[self.pos..self.cap]
    }

    fn fill(&mut self) -> Result<usize> {
        self.pos = 0;
        self.cap = 0;
        let n = self.inner.read(&mut self.buf)?;
        assert!(n <= self.buf.len(), "Read::read returned more bytes than the buffer");
        self.cap = n;
        Ok(n)
    }
}

impl<R: Read> Read for BufReader<R> {
    fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        if self.pos >= self.cap {
            // Large reads skip the buffer entirely.
            if out.len() >= self.buf.len() {
                return self.inner.read(out);
            }
            if self.fill()? == 0 {
                return Ok(0);
            }
        }
        let n = out.len().min(self.cap - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl<R: Read> BufRead for BufReader<R> {
    fn fill_buf(&mut self) -> Result<&[u8]> {
        if self.pos >= self.cap {
            self.fill()?;
        }
        Ok(&self.buf[self.pos..self.cap])
    }

    fn consume(&mut self, n: usize) {
        self.pos = (self.pos + n).min(self.cap);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeekFrom {
    Start(u64),
    End(i64),
    Current(i64),
}

pub trait Seek {
    /// Moves the position; returns the new position from the start.
    fn seek(&mut self, pos: SeekFrom) -> Result<u64>;

    fn rewind(&mut self) -> Result<()> {
        self.seek(SeekFrom::Start(0)).map(|_| ())
    }

    fn stream_position(&mut self) -> Result<u64> {
        self.seek(SeekFrom::Current(0))
    }
}

pub trait Write {
    /// Writes some prefix of `buf`, returning how many bytes were written.
    fn write(&mut self, buf: &[u8]) -> Result<usize>;

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }

    fn write_all(&mut self, mut buf: &[u8]) -> Result<()> {
        while !buf.is_empty() {
            match self.write(buf)? {
                0 => return Err(ErrorKind::WriteZero.into()),
                n => buf = &buf[n..],
            }
        }
        Ok(())
    }

    /// Formats into this writer, reporting the first I/O error (not just
    /// `fmt::Error`).
    fn write_fmt(&mut self, args: fmt::Arguments<'_>) -> Result<()> {
        struct Adapter<'a, W: ?Sized> {
            inner: &'a mut W,
            error: Option<Error>,
        }
        impl<W: Write + ?Sized> fmt::Write for Adapter<'_, W> {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                self.inner.write_all(s.as_bytes()).map_err(|e| {
                    self.error = Some(e);
                    fmt::Error
                })
            }
        }
        let mut a = Adapter { inner: self, error: None };
        match fmt::write(&mut a, args) {
            Ok(()) => Ok(()),
            Err(_) => Err(a.error.unwrap_or_else(|| Error::new(ErrorKind::Other, "formatter error"))),
        }
    }
}

impl Write for alloc::vec::Vec<u8> {
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        self.extend_from_slice(buf);
        Ok(buf.len())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    Stdout,
    Stderr,
}

/// Handles that standard input and output go to. A shell points them at a
/// file or pipe end while it runs a built-in command with redirections.
static STDIN_HANDLE: AtomicU64 = AtomicU64::new(fernt_abi::STDIN);
static STDOUT_HANDLE: AtomicU64 = AtomicU64::new(fernt_abi::STDOUT);

/// Sends standard output (`print!`, `println!`) to `handle`, a file or pipe
/// end of this process; `None` restores the real standard output.
pub fn redirect_stdout(handle: Option<u64>) {
    STDOUT_HANDLE.store(handle.unwrap_or(fernt_abi::STDOUT), Ordering::Relaxed);
}

/// Reads standard input from `handle`, a file or pipe end of this process;
/// `None` restores the real standard input.
pub fn redirect_stdin(handle: Option<u64>) {
    STDIN_HANDLE.store(handle.unwrap_or(fernt_abi::STDIN), Ordering::Relaxed);
}

impl Stream {
    fn fd(self) -> u64 {
        match self {
            Stream::Stdout => STDOUT_HANDLE.load(Ordering::Relaxed),
            Stream::Stderr => fernt_abi::STDERR,
        }
    }
}

/// Handle to the process's standard input. It exists only when the parent
/// connected one (e.g. `Command::spawn_piped`); otherwise reads fail.
pub struct Stdin;

pub fn stdin() -> Stdin {
    Stdin
}

impl Read for Stdin {
    /// Blocks until input arrives; 0 at end of input.
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        match STDIN_HANDLE.load(Ordering::Relaxed) {
            fernt_abi::STDIN => sys::read_stdin(buf),
            handle => sys::read_handle(handle, buf),
        }
    }
}

/// Handle to the process's standard output (unbuffered; `print!` batches
/// each call into as few system calls as possible).
pub struct Stdout;
/// Handle to the process's standard error.
pub struct Stderr;

pub fn stdout() -> Stdout {
    Stdout
}

pub fn stderr() -> Stderr {
    Stderr
}

impl Write for Stdout {
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        sys::write(Stream::Stdout.fd(), buf)
    }
}

impl Write for Stderr {
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        sys::write(Stream::Stderr.fd(), buf)
    }
}

/// Collects formatted output in a fixed buffer and hands it to `sink` in
/// chunks of at most `N` bytes. Lets `print!` format without allocating and
/// with one system call per chunk instead of one per formatting fragment.
pub struct ChunkWriter<const N: usize, F: FnMut(&[u8]) -> Result<()>> {
    buf: [u8; N],
    len: usize,
    sink: F,
    error: Option<Error>,
}

impl<const N: usize, F: FnMut(&[u8]) -> Result<()>> ChunkWriter<N, F> {
    pub fn new(sink: F) -> Self {
        ChunkWriter { buf: [0; N], len: 0, sink, error: None }
    }

    fn drain(&mut self) {
        if self.len > 0 && self.error.is_none() {
            if let Err(e) = (self.sink)(&self.buf[..self.len]) {
                self.error = Some(e);
            }
        }
        self.len = 0;
    }

    /// Emits any buffered bytes and returns the first error encountered.
    pub fn finish(mut self) -> Result<()> {
        self.drain();
        self.error.map_or(Ok(()), Err)
    }
}

impl<const N: usize, F: FnMut(&[u8]) -> Result<()>> fmt::Write for ChunkWriter<N, F> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let mut bytes = s.as_bytes();
        while !bytes.is_empty() {
            if self.len == N {
                self.drain();
            }
            let n = (N - self.len).min(bytes.len());
            self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
            self.len += n;
            bytes = &bytes[n..];
        }
        Ok(())
    }
}

#[doc(hidden)]
pub fn _print(stream: Stream, args: fmt::Arguments<'_>) {
    let fd = stream.fd();
    let mut w = ChunkWriter::<256, _>::new(|chunk| {
        let mut rest = chunk;
        while !rest.is_empty() {
            match sys::write(fd, rest)? {
                0 => return Err(ErrorKind::WriteZero.into()),
                n => rest = &rest[n..],
            }
        }
        Ok(())
    });
    let _ = fmt::write(&mut w, args);
    // Like std's print!, a failure to write stdout is fatal.
    if let Err(e) = w.finish() {
        panic!("failed printing to {:?}: {}", stream, e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec::Vec;
    use core::fmt::Write as _;

    #[test]
    fn write_all_and_write_fmt_on_vec() {
        let mut v: Vec<u8> = Vec::new();
        v.write_all(b"FerNT ").unwrap();
        Write::write_fmt(&mut v, format_args!("{}-{:04}", "std", 7)).unwrap();
        assert_eq!(v, b"FerNT std-0007");
    }

    #[test]
    fn read_helpers_on_slices() {
        let data: Vec<u8> = (0..20_000u32).map(|i| i as u8).collect();
        let mut src = &data[..];
        let mut head = [0u8; 3];
        src.read_exact(&mut head).unwrap();
        let mut rest = Vec::new();
        assert_eq!(src.read_to_end(&mut rest).unwrap(), 19_997);
        assert_eq!(head, [0, 1, 2]);
        assert_eq!(&rest[..], &data[3..]);
        let mut short = &b"ab"[..];
        assert_eq!(short.read_exact(&mut [0u8; 3]).unwrap_err().kind(), ErrorKind::UnexpectedEof);
        let mut s = String::from(">");
        "zażółć".as_bytes().read_to_string(&mut s).unwrap();
        assert_eq!(s, ">zażółć");
        let mut bad = &[0xFFu8, 0xFE][..];
        assert_eq!(bad.read_to_string(&mut s).unwrap_err().kind(), ErrorKind::InvalidData);
    }

    struct InspectingReader<'a> {
        data: &'a [u8],
        max_read: usize,
        terminal: Result<usize>,
        chunks: Vec<usize>,
    }

    impl Read for InspectingReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
            assert!(buf.iter().all(|&byte| byte == 0), "read buffer must be initialized to zero");
            self.chunks.push(buf.len());
            // Dirty the whole buffer, including bytes not counted as read.
            buf.fill(0xA5);
            if self.data.is_empty() {
                return self.terminal;
            }
            let n = buf.len().min(self.data.len()).min(self.max_read);
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    #[test]
    fn read_to_end_initializes_buffers_and_grows_on_full_reads() {
        let data: Vec<u8> = (0..20_000u32).map(|i| i as u8).collect();
        let mut reader = InspectingReader { data: &data, max_read: usize::MAX, terminal: Ok(0), chunks: Vec::new() };
        // Leave nonzero bytes in spare capacity to catch uninitialized reads.
        let mut buf = alloc::vec![0xA5; 32 * 1024];
        buf.truncate(3);
        buf.copy_from_slice(b"pre");
        assert_eq!(reader.read_to_end(&mut buf).unwrap(), data.len());
        assert_eq!(&buf[..3], b"pre");
        assert_eq!(&buf[3..], &data);
        assert_eq!(reader.chunks, [8 * 1024, 16 * 1024, 16 * 1024]);
    }

    #[test]
    fn read_to_end_appends_partial_reads_without_growing_chunks() {
        let mut reader = InspectingReader { data: b"abcde", max_read: 2, terminal: Ok(0), chunks: Vec::new() };
        let mut buf = b"prefix:".to_vec();
        assert_eq!(reader.read_to_end(&mut buf).unwrap(), 5);
        assert_eq!(buf, b"prefix:abcde");
        assert_eq!(reader.chunks, [8 * 1024; 4]);
        reader.data = b"fg";
        assert_eq!(reader.read_to_end(&mut buf).unwrap(), 2);
        assert_eq!(buf, b"prefix:abcdefg");
    }

    #[test]
    fn read_to_end_eof_preserves_existing_bytes() {
        for prefix in [&b""[..], &b"prefix"[..]] {
            let mut reader = InspectingReader { data: b"", max_read: 1, terminal: Ok(0), chunks: Vec::new() };
            let mut buf = prefix.to_vec();
            assert_eq!(reader.read_to_end(&mut buf).unwrap(), 0);
            assert_eq!(buf, prefix);
            assert_eq!(reader.chunks, [8 * 1024]);
        }
    }

    #[test]
    fn read_to_end_error_preserves_prefix_and_previously_read_bytes() {
        let error = Error::new(ErrorKind::Other, "reader failed");
        for data in [&b""[..], &b"abcde"[..]] {
            let mut reader = InspectingReader { data, max_read: 2, terminal: Err(error), chunks: Vec::new() };
            let mut buf = b"prefix:".to_vec();
            assert_eq!(reader.read_to_end(&mut buf).unwrap_err(), error);
            assert_eq!(&buf[..7], b"prefix:");
            assert_eq!(&buf[7..], data);
        }
    }

    #[test]
    fn read_to_end_oversized_count_preserves_previously_read_bytes() {
        for count in [8 * 1024 + 1, usize::MAX] {
            let mut reader = InspectingReader { data: b"ab", max_read: 1, terminal: Ok(count), chunks: Vec::new() };
            let mut buf = b"prefix:".to_vec();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| reader.read_to_end(&mut buf)));
            assert!(result.is_err());
            assert_eq!(buf, b"prefix:ab");
        }
    }

    /// A source that returns at most `1` bytes per read, to force refills.
    struct Dribble<'a> {
        data: &'a [u8],
    }

    impl Read for Dribble<'_> {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
            let n = buf.len().min(self.data.len()).min(1);
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    #[test]
    fn buf_reader_reads_lines_across_refills() {
        let data = "one\ntwo\n\nzażółć\nlast";
        let mut r = BufReader::with_capacity(4, Dribble { data: data.as_bytes() });
        let mut first = String::new();
        assert_eq!(r.read_line(&mut first).unwrap(), 4);
        assert_eq!(first, "one\n");
        let mut lines = Vec::new();
        loop {
            let mut line = String::new();
            if r.read_line(&mut line).unwrap() == 0 {
                break;
            }
            lines.push(line);
        }
        assert_eq!(lines, ["two\n", "\n", "zażółć\n", "last"]);
    }

    #[test]
    fn buf_reader_buffers_small_reads_and_passes_large_ones() {
        let data: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();
        let mut r = BufReader::with_capacity(16, &data[..]);
        let mut head = [0u8; 3];
        r.read_exact(&mut head).unwrap();
        assert_eq!(head, [0, 1, 2]);
        assert_eq!(r.buffer(), &data[3..16]);
        assert_eq!(r.fill_buf().unwrap(), &data[3..16]);
        r.consume(2);
        assert_eq!(r.buffer(), &data[5..16]);
        let mut rest = Vec::new();
        assert_eq!(r.read_to_end(&mut rest).unwrap(), 9_995);
        assert_eq!(&rest[..], &data[5..]);
        let mut r = BufReader::with_capacity(4, &b"ab\nc"[..]);
        let mut until = Vec::new();
        assert_eq!(r.read_until(b'\n', &mut until).unwrap(), 3);
        assert_eq!(until, b"ab\n");
        assert_eq!(r.buffer(), b"c");
        let r = BufReader::new(&b"xyz"[..]);
        assert_eq!(r.into_inner(), b"xyz");
        let mut r = BufReader::new(Dribble { data: &[0xFF, 0xFE, b'\n'][..] });
        let mut line = String::new();
        assert_eq!(r.read_line(&mut line).unwrap_err().kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn write_zero_is_an_error() {
        struct Full;
        impl Write for Full {
            fn write(&mut self, _: &[u8]) -> Result<usize> {
                Ok(0)
            }
        }
        assert_eq!(Full.write_all(b"x").unwrap_err().kind(), ErrorKind::WriteZero);
        assert_eq!(Full.write_all(b"").map_err(|e| e.kind()), Ok(()));
    }

    #[test]
    fn chunk_writer_splits_and_preserves_bytes() {
        let mut chunks: Vec<Vec<u8>> = Vec::new();
        let mut w = ChunkWriter::<8, _>::new(|c: &[u8]| {
            chunks.push(c.to_vec());
            Ok(())
        });
        let (word, number, accent) = ("abcdefghij", 12345, "ż");
        write!(w, "{word}|{number}|{accent}").unwrap();
        w.finish().unwrap();
        assert!(chunks.iter().all(|c| c.len() <= 8 && !c.is_empty()));
        let joined: Vec<u8> = chunks.concat();
        assert_eq!(String::from_utf8(joined).unwrap(), "abcdefghij|12345|ż");
    }

    #[test]
    fn chunk_writer_reports_sink_errors() {
        let w = ChunkWriter::<4, _>::new(|_: &[u8]| Err(crate::error::Error::from(fernt_abi::Errno::Fault)));
        let mut w = w;
        write!(w, "hello").unwrap();
        assert_eq!(w.finish().unwrap_err().kind(), ErrorKind::BadAddress);
    }
}
