//! Reading newline-delimited input without trusting its line lengths.

use std::io::{self, BufRead};

fn push_bounded(out: &mut Vec<u8>, bytes: &[u8], max: usize, truncated: &mut bool) {
    let room = max.saturating_sub(out.len());
    if bytes.len() > room {
        *truncated = true;
    }
    out.extend_from_slice(&bytes[..bytes.len().min(room)]);
}

/// Read one line into `out` (without the `\n` or a trailing `\r`), keeping at most `max`
/// bytes and discarding the rest of an over-long line. Returns `None` at end of input, else
/// whether the line was truncated.
pub fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max: usize,
) -> io::Result<Option<bool>> {
    out.clear();
    let mut truncated = false;
    let mut read_any = false;
    // A `\r` at the end of a buffer is held back until the next byte shows whether it is part
    // of `\r\n`, so a line of length `max` ending in `\r\n` is not marked truncated.
    let mut pending_cr = false;
    loop {
        let buf = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if buf.is_empty() {
            if pending_cr {
                push_bounded(out, b"\r", max, &mut truncated);
            }
            return Ok(read_any.then_some(truncated));
        }
        read_any = true;
        let (chunk, used, done) = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => (&buf[..i], i + 1, true),
            None => (buf, buf.len(), false),
        };
        if done {
            if !chunk.is_empty() {
                if pending_cr {
                    push_bounded(out, b"\r", max, &mut truncated);
                }
                let body = chunk.strip_suffix(b"\r").unwrap_or(chunk);
                push_bounded(out, body, max, &mut truncated);
            }
            reader.consume(used);
            return Ok(Some(truncated));
        }
        if pending_cr {
            push_bounded(out, b"\r", max, &mut truncated);
            pending_cr = false;
        }
        if let Some(head) = chunk.strip_suffix(b"\r") {
            push_bounded(out, head, max, &mut truncated);
            pending_cr = true;
        } else {
            push_bounded(out, chunk, max, &mut truncated);
        }
        reader.consume(used);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_with_cap(input: &[u8], max: usize, buf_cap: usize) -> Vec<(String, bool)> {
        let mut r = io::BufReader::with_capacity(buf_cap, input);
        let mut out = Vec::new();
        let mut lines = Vec::new();
        while let Some(t) = read_line_bounded(&mut r, &mut out, max).expect("read") {
            lines.push((String::from_utf8_lossy(&out).into_owned(), t));
        }
        lines
    }

    fn all(input: &[u8], max: usize) -> Vec<(String, bool)> {
        all_with_cap(input, max, 4)
    }

    #[test]
    fn splits_and_truncates() {
        let got = all(b"one\r\ntwo\n0123456789abcdef\nlast", 8);
        assert_eq!(
            got,
            [
                ("one".to_owned(), false),
                ("two".to_owned(), false),
                ("01234567".to_owned(), true),
                ("last".to_owned(), false)
            ]
        );
        assert!(all(b"", 8).is_empty());
        assert_eq!(all(b"\n\n", 8).len(), 2);
    }

    #[test]
    fn exact_max_crlf_is_not_marked_truncated() {
        for cap in [1, 4, 8, 9, 10, 64] {
            let got = all_with_cap(b"12345678\r\n123456789\r\n1234\r\r\n12345678\r", 8, cap);
            assert_eq!(
                got,
                [
                    ("12345678".to_owned(), false),
                    ("12345678".to_owned(), true),
                    ("1234\r".to_owned(), false),
                    ("12345678".to_owned(), true),
                ],
                "buf_cap={cap}"
            );
        }
    }

    #[test]
    fn huge_line_uses_bounded_memory() {
        let input = vec![b'x'; 10 * 1024 * 1024];
        let mut r = io::BufReader::new(&input[..]);
        let mut out = Vec::new();
        assert_eq!(
            read_line_bounded(&mut r, &mut out, 1024).expect("read"),
            Some(true)
        );
        assert_eq!(out.len(), 1024);
        assert!(out.capacity() < 64 * 1024);
    }
}
