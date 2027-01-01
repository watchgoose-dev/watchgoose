// SPDX-License-Identifier: MPL-2.0

use crate::{
    bser::{self, DecodeError, MAGIC_V1, Sender},
    codec::ReadProgress,
    json::{self, Style},
    utf8::{AcceptedStrings, fit_for_json},
    value::Value,
};
use std::io::{self, BufRead, BufWriter, Read, Write};
use thiserror::Error;
use watchgoose_types::bser::{MAGIC_V2, MAX_REQUEST_LEN, MessageLen, decode_len};

const MIN_READ_SIZE: usize = 4 * 1024;
const MAX_READ_SIZE: usize = 64 * 1024;
const WRITE_SIZE: usize = 64 * 1024;
const MAX_KEPT_BUFFER: usize = 4 * MAX_READ_SIZE;
const MAX_ANSWER_LEN: usize = i32::MAX as usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    Json(Style),
    Bser(bser::Version),
}

impl Encoding {
    pub fn accepted_strings(self) -> AcceptedStrings {
        match self {
            Self::Json(_) => AcceptedStrings::OnlyUtf8,
            Self::Bser(_) => AcceptedStrings::Any,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Message {
    pub value: Value,
    pub duplicate_key: Option<String>,
    pub encoding: Encoding,
}

pub fn write_message<W: Write>(
    writer: &mut W,
    value: &Value,
    encoding: Encoding,
) -> io::Result<()> {
    let mut writer = BufWriter::with_capacity(WRITE_SIZE, writer);
    match encoding {
        Encoding::Json(style) => write_json(&mut writer, value, style)?,
        Encoding::Bser(version) => writer.write_all(&bser::encode(value, version))?,
    }
    writer.flush()
}

pub fn encode_message(value: &Value, encoding: Encoding) -> io::Result<Vec<u8>> {
    match encoding {
        Encoding::Json(style) => {
            let mut bytes = Vec::new();
            write_json(&mut bytes, value, style)?;
            Ok(bytes)
        }
        Encoding::Bser(version) => Ok(bser::encode(value, version)),
    }
}

fn write_json<W: Write>(writer: &mut W, value: &Value, style: Style) -> io::Result<()> {
    let fitting = fit_for_json(value)?;
    json::write(writer, &fitting, style)?;
    writer.write_all(b"\n")
}

#[derive(Debug, Error)]
pub enum ReadError {
    #[error("reading failed: {0}")]
    Io(#[from] io::Error),
    #[error("the connection was closed in the middle of a message")]
    Truncated,
    #[error("invalid json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid BSER: {0}")]
    Bser(#[from] DecodeError),
    #[error("a message is longer than {limit} bytes")]
    TooLong { limit: usize },
}

// <llm-prose>
/// Decodes BSER and JSON messages from a byte stream without doing I/O.
///
/// Call `decode` until it returns `None`, then feed more bytes with `fill`, or call
/// `finish` at the end of the stream. Messages starting with a two-byte magic number are
/// BSER, and everything else is JSON ending with a newline.
// </llm-prose>
#[derive(Debug)]
pub struct MessageDecoder {
    sender: Sender,
    buffer: Vec<u8>,
    // <llm-prose>
    /// `buffer[..searched]` has no newline.
    // </llm-prose>
    searched: usize,
}

impl MessageDecoder {
    pub fn new(sender: Sender) -> Self {
        Self { sender, buffer: Vec::new(), searched: 0 }
    }

    pub fn len(&self) -> usize {
        self.buffer.len()
    }

    // <llm-prose>
    /// Returns `None` before enough bytes arrive. We also use this after errors to answer
    /// in the client's encoding.
    // </llm-prose>
    pub fn encoding(&self) -> Option<Encoding> {
        if self.buffer.starts_with(&MAGIC_V1) {
            Some(Encoding::Bser(bser::Version::V1))
        } else if let Some(rest) = self.buffer.strip_prefix(&MAGIC_V2) {
            let capabilities = u32::from_ne_bytes(*rest.first_chunk()?);
            Some(Encoding::Bser(bser::Version::V2 { capabilities }))
        } else {
            self.buffer.first().map(|_| Encoding::Json(Style::Compact))
        }
    }

    // <llm-prose>
    /// Returns the next message, or `None` when more bytes are needed.
    ///
    /// After an error, the stream can't be continued because we don't know where the next
    /// message starts.
    // </llm-prose>
    pub fn decode(&mut self) -> Result<Option<Message>, ReadError> {
        if self.buffer.len() < 2 {
            return Ok(None);
        }
        let decoded = match self.encoding() {
            None => return Ok(None),
            Some(Encoding::Json(_)) => self.decode_json_line()?,
            Some(Encoding::Bser(version @ bser::Version::V1)) => {
                self.decode_bser(version, MAGIC_V1.len())?
            }
            Some(Encoding::Bser(version @ bser::Version::V2 { .. })) => {
                self.decode_bser(version, MAGIC_V2.len() + size_of::<u32>())?
            }
        };
        let Some(Decoded { message, len }) = decoded else { return Ok(None) };
        self.buffer.drain(..len);
        self.searched = 0;
        // <llm-prose>
        // The other side may stay idle for hours and the daemon can have thousands of
        // clients, so we drop unneeded buffer capacity.
        // </llm-prose>
        if self.buffer.is_empty() {
            self.buffer = Vec::new();
        } else if self.buffer.capacity() > MAX_KEPT_BUFFER {
            self.buffer.shrink_to(MAX_READ_SIZE);
        }
        Ok(Some(message))
    }

    fn decode_bser(
        &self,
        version: bser::Version,
        start: usize,
    ) -> Result<Option<Decoded>, ReadError> {
        let len = decode_len(&self.buffer[start..]).map_err(DecodeError::from)?;
        let Some(MessageLen { prefix, body }) = len else {
            return Ok(None);
        };
        if body > self.max_len() {
            return Err(ReadError::TooLong { limit: self.max_len() });
        }
        let start = start + prefix;
        let len = start + body;
        let Some(body) = self.buffer.get(start..len) else { return Ok(None) };
        let progress = ReadProgress::new(self.sender.max_values());
        let value = bser::decode_with(body, self.sender, &progress)?;
        let duplicate_key = progress.into_duplicate_key();
        let message = Message { value, duplicate_key, encoding: Encoding::Bser(version) };
        Ok(Some(Decoded { message, len }))
    }

    fn decode_json_line(&mut self) -> Result<Option<Decoded>, ReadError> {
        let newline = self.buffer[self.searched..].iter().position(|b| *b == b'\n');
        let newline = newline.map(|newline| self.searched + newline);
        self.searched = newline.unwrap_or(self.buffer.len());
        if self.searched > self.max_len() {
            return Err(ReadError::TooLong { limit: self.max_len() });
        }
        let Some(newline) = newline else { return Ok(None) };
        let progress = ReadProgress::new(self.sender.max_values());
        let value = json::parse_with(&self.buffer[..newline], &progress)?;
        let duplicate_key = progress.into_duplicate_key();
        let encoding = Encoding::Json(Style::Compact);
        let message = Message { value, duplicate_key, encoding };
        Ok(Some(Decoded { message, len: newline + 1 }))
    }

    fn max_len(&self) -> usize {
        match self.sender {
            Sender::Daemon | Sender::File => MAX_ANSWER_LEN,
            Sender::Client => MAX_REQUEST_LEN,
        }
    }

    // <llm-prose>
    /// Calls `read` once for more bytes and returns its result.
    ///
    /// We grow the buffer as bytes arrive rather than pre-allocating a BSER message's
    /// claimed length, so a client can't force a large allocation with a few bytes.
    // </llm-prose>
    pub fn fill<F>(&mut self, read: F) -> io::Result<usize>
    where
        F: FnOnce(&mut [u8]) -> io::Result<usize>,
    {
        let old_len = self.buffer.len();
        let room = old_len.clamp(MIN_READ_SIZE, MAX_READ_SIZE);
        self.buffer.resize(old_len + room, 0);
        let result = read(&mut self.buffer[old_len..]);
        self.buffer.truncate(old_len + *result.as_ref().unwrap_or(&0));
        result
    }

    pub fn finish(&self) -> Result<(), ReadError> {
        match self.buffer.as_slice() {
            [] => Ok(()),
            [byte] if byte.is_ascii_whitespace() => Ok(()),
            [_, ..] => Err(ReadError::Truncated),
        }
    }
}

struct Decoded {
    message: Message,
    len: usize,
}

#[derive(Debug)]
pub struct MessageReader<R> {
    reader: R,
    decoder: MessageDecoder,
}

impl<R: Read> MessageReader<R> {
    pub fn new(reader: R, sender: Sender) -> Self {
        Self { reader, decoder: MessageDecoder::new(sender) }
    }

    pub fn read(&mut self) -> Result<Option<Message>, ReadError> {
        loop {
            if let Some(message) = self.decoder.decode()? {
                return Ok(Some(message));
            }
            match self.decoder.fill(|buffer| self.reader.read(buffer)) {
                Ok(0) => return self.decoder.finish().map(|()| None),
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
}

// <llm-prose>
/// Reads a command from stdin for the command-line tool's `-j` option. Unlike socket
/// messages, JSON here can span multiple lines and doesn't need a trailing newline.
// </llm-prose>
pub fn read_command<R: Read>(mut reader: R) -> Result<Message, ReadError> {
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes)?;
    if bytes.starts_with(&MAGIC_V1) || bytes.starts_with(&MAGIC_V2) {
        return MessageReader::new(bytes.as_slice(), Sender::Client)
            .read()?
            .ok_or(ReadError::Truncated);
    }
    let progress = ReadProgress::new(usize::MAX);
    let value = json::parse_with(&bytes, &progress)?;
    let duplicate_key = progress.into_duplicate_key();
    Ok(Message { value, duplicate_key, encoding: Encoding::Json(Style::Compact) })
}

pub fn read_persistent_command(mut reader: impl BufRead) -> Result<Message, ReadError> {
    if reader.fill_buf()?.first() == Some(&MAGIC_V1[0]) {
        return read_command(reader);
    }
    let progress = ReadProgress::new(usize::MAX);
    let value = json::read_with(reader, &progress)?;
    let duplicate_key = progress.into_duplicate_key();
    Ok(Message { value, duplicate_key, encoding: Encoding::Json(Style::Compact) })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::value::testing::{Strings, untabled, values};
    use hegel::{TestCase, generators as gs};

    struct SmallReads<'a> {
        rest: &'a [u8],
        sizes: Vec<usize>,
    }

    impl Read for SmallReads<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let size = self.sizes.pop().unwrap_or(usize::MAX);
            let len = size.min(self.rest.len()).min(buffer.len());
            buffer[..len].copy_from_slice(&self.rest[..len]);
            self.rest = &self.rest[len..];
            Ok(len)
        }
    }

    #[test]
    fn a_persistent_json_command_needs_no_newline_or_eof() {
        let request = b" [\n\"version\", {\"a\": 1, \"a\": 2}]";
        let reader =
            request.as_slice().chain(io::repeat(0)).take(request.len() as u64 + 1);
        let mut reader = io::BufReader::new(reader);
        let message =
            read_persistent_command(&mut reader).expect("the request is complete");
        assert_eq!(reader.fill_buf().expect("the next byte is buffered"), &[0]);
        assert_eq!(message.duplicate_key.as_deref(), Some("a"));
        assert_eq!(message.encoding, Encoding::Json(Style::Compact));
    }

    #[test]
    fn an_empty_or_incomplete_persistent_json_command_is_rejected() {
        for request in [&b""[..], b"[\"version\""] {
            let result = read_persistent_command(request);
            assert!(matches!(result, Err(ReadError::Json(error)) if error.is_eof()));
        }
    }

    #[test]
    fn a_persistent_bser_command_uses_the_same_decoding() {
        let value = Value::Array(vec![]);
        for version in [bser::Version::V1, bser::Version::V2 { capabilities: 0 }] {
            let encoding = Encoding::Bser(version);
            let mut request = Vec::new();
            write_message(&mut request, &value, encoding).expect("BSER written");
            let message = read_persistent_command(request.as_slice()).expect("BSER read");
            assert_eq!(message.value, value);
            assert_eq!(message.encoding, encoding);
        }
    }

    #[hegel::composite]
    fn encodings(tc: &TestCase) -> Encoding {
        match tc.draw(gs::integers::<u8>().max_value(2)) {
            0 => Encoding::Json(Style::Compact),
            1 => Encoding::Bser(bser::Version::V1),
            _ => Encoding::Bser(bser::Version::V2 { capabilities: 0 }),
        }
    }

    #[hegel::test(test_cases = 2000)]
    fn messages_are_read_back_however_they_are_split(tc: TestCase) {
        let count = tc.draw(gs::integers::<usize>().min_value(1).max_value(4));
        let mut sent = Vec::new();
        let mut stream = Vec::new();
        for _ in 0..count {
            let value = Value::Array(vec![tc.draw(values())]);
            let encoding = tc.draw(encodings());
            if encoding.accepted_strings() == AcceptedStrings::OnlyUtf8
                && !value.is_utf8()
            {
                let before = stream.clone();
                write_message(&mut stream, &value, encoding)
                    .expect_err("JSON has no way to represent this");
                assert_eq!(stream, before, "nothing is written");
                continue;
            }
            write_message(&mut stream, &value, encoding).expect("message written");
            sent.push((value, encoding));
        }
        let sizes = gs::vecs(gs::integers::<usize>().min_value(1).max_value(9));
        let sizes = tc.draw(sizes.max_size(200));
        let mut reader =
            MessageReader::new(SmallReads { rest: &stream, sizes }, Sender::Daemon);
        for (value, encoding) in sent {
            let received =
                reader.read().expect("message is valid").expect("message is there");
            assert_eq!(received.encoding, encoding);
            // <llm-prose>
            // JSON and BSER v1 encode `Text` and `Bytes` identically, so we compare the
            // re-encoded bytes instead of the decoded values.
            // </llm-prose>
            let mut again = Vec::new();
            write_message(&mut again, &received.value, encoding)
                .expect("message written");
            let value = untabled(value, Strings::BytesAndText);
            let mut expected = Vec::new();
            write_message(&mut expected, &value, encoding).expect("message written");
            assert_eq!(again, expected);
        }
        assert!(reader.read().expect("stream ends between messages").is_none());
    }

    #[test]
    fn a_large_request_isnt_kept() {
        let large = format!("[\"{}\"]\n", "x".repeat(1024 * 1024));
        let stream = [large.as_bytes(), b"[1]\n[2]\n"].concat();
        let mut reader = MessageReader::new(stream.as_slice(), Sender::Client);
        let mut read = || {
            let message = reader.read().expect("message is valid");
            let kept = reader.decoder.buffer.capacity();
            assert!(kept <= MAX_KEPT_BUFFER, "{kept} bytes are kept");
            message.map(|message| message.value)
        };
        assert!(read().is_some());
        assert_eq!(read(), Some(Value::Array(vec![Value::Int(1)])));
        assert_eq!(read(), Some(Value::Array(vec![Value::Int(2)])));
        assert_eq!(read(), None);
    }

    #[test]
    fn a_decoder_without_bytes_has_no_memory() {
        let mut decoder = MessageDecoder::new(Sender::Client);
        let mut request = &b"[1]\n"[..];
        assert_eq!(decoder.fill(|buffer| request.read(buffer)).expect("bytes read"), 4);
        assert!(decoder.decode().expect("the request is valid").is_some());
        assert_eq!(decoder.buffer.capacity(), 0);
        assert!(decoder.decode().expect("there is no request").is_none());
    }

    #[hegel::test(test_cases = 3000)]
    fn arbitrary_streams_end_or_fail_cleanly(tc: TestCase) {
        let mut stream = tc.draw(gs::sampled_from(vec![
            vec![],
            MAGIC_V1.to_vec(),
            MAGIC_V2.to_vec(),
            b"[".to_vec(),
        ]));
        stream.extend(tc.draw(gs::vecs(gs::integers::<u8>()).max_size(60)));
        let mut reader = MessageReader::new(stream.as_slice(), Sender::Client);
        while let Ok(Some(_)) = reader.read() {}
    }

    #[test]
    fn a_request_that_is_too_long_is_rejected() {
        let claim = [&MAGIC_V1[..], &[6], &i64::MAX.to_ne_bytes()].concat();
        let json = vec![b' '; MAX_REQUEST_LEN + 2 * MAX_READ_SIZE];
        for stream in [claim, json] {
            let error = MessageReader::new(stream.as_slice(), Sender::Client)
                .read()
                .expect_err("the message is too long");
            let expected = ReadError::TooLong { limit: MAX_REQUEST_LEN };
            assert_eq!(error.to_string(), expected.to_string());
        }
        for (len, is_accepted) in [(MAX_REQUEST_LEN, true), (MAX_REQUEST_LEN + 1, false)]
        {
            let json = format!("[{}]\n", " ".repeat(len - 2));
            let read = MessageReader::new(json.as_bytes(), Sender::Client).read();
            assert_eq!(read.is_ok(), is_accepted, "{len} bytes without the newline");
        }
        let zeros = format!("[0{}]\n", ",0".repeat(Sender::Client.max_values()));
        let error = MessageReader::new(zeros.as_bytes(), Sender::Client)
            .read()
            .expect_err("the message has too many values");
        assert!(error.to_string().contains("too many values"), "{error}");
    }
}
