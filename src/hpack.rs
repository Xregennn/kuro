//! HTTP/2 header decompression (RFC 7541).

use std::collections::VecDeque;

use httlib_huffman::DecoderSpeed;

/// Headers with an index that both sides know from the start.
const STATIC: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

/// Largest table accepted, whatever the two sides have agreed on.
const MAX_TABLE: usize = 1024 * 1024;

/// Largest total size of the headers in one block.
const MAX_HEADERS: usize = 1024 * 1024;

type Field = (String, String);

/// The header table of one direction.
pub struct Decoder {
    table: VecDeque<Field>,
    size: usize,
    limit: usize,
}

impl Default for Decoder {
    fn default() -> Self {
        Self {
            table: VecDeque::new(),
            size: 0,
            limit: 4096,
        }
    }
}

impl Decoder {
    /// Decodes a complete header block, or returns `None` if it is malformed.
    pub fn decode(&mut self, block: &[u8]) -> Option<Vec<Field>> {
        let mut rest = block;
        let mut fields = Vec::new();
        let mut total = 0;
        while let Some(&first) = rest.first() {
            let (name, value) = if first & 0x80 != 0 {
                let index = integer(&mut rest, 7)?;
                self.get(index)?.clone()
            } else if first & 0xe0 == 0x20 {
                self.limit = integer(&mut rest, 5).filter(|limit| *limit <= MAX_TABLE)?;
                self.shrink();
                continue;
            } else {
                let keep = first & 0xc0 == 0x40;
                let name = match integer(&mut rest, if keep { 6 } else { 4 })? {
                    0 => string(&mut rest)?,
                    index => self.get(index)?.0.clone(),
                };
                let field = (name, string(&mut rest)?);
                if keep {
                    self.size += size(&field);
                    self.table.push_front(field.clone());
                    self.shrink();
                }
                field
            };
            total += name.len() + value.len() + 32;
            if total > MAX_HEADERS {
                return None;
            }
            fields.push((name, value));
        }
        Some(fields)
    }

    fn get(&self, index: usize) -> Option<Field> {
        let index = index.checked_sub(1)?;
        match STATIC.get(index) {
            Some((name, value)) => Some(((*name).to_owned(), (*value).to_owned())),
            None => self.table.get(index - STATIC.len()).cloned(),
        }
    }

    fn shrink(&mut self) {
        while self.size > self.limit {
            let Some(oldest) = self.table.pop_back() else {
                break;
            };
            self.size -= size(&oldest);
        }
    }
}

fn size((name, value): &Field) -> usize {
    name.len() + value.len() + 32
}

/// Reads a number that starts in the low bits of the first byte.
fn integer(data: &mut &[u8], bits: u8) -> Option<usize> {
    let mask = (1u8 << bits) - 1;
    let (&first, mut rest) = data.split_first()?;
    let mut value = usize::from(first & mask);
    if first & mask == mask {
        for shift in (0..).step_by(7) {
            if shift > 21 {
                return None;
            }
            let (&byte, next) = rest.split_first()?;
            rest = next;
            value += usize::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                break;
            }
        }
    }
    *data = rest;
    Some(value)
}

fn string(data: &mut &[u8]) -> Option<String> {
    let packed = data.first()? & 0x80 != 0;
    let len = integer(data, 7)?;
    let (text, rest) = data.split_at_checked(len)?;
    *data = rest;
    if !packed {
        return Some(String::from_utf8_lossy(text).into_owned());
    }
    let mut out = Vec::new();
    httlib_huffman::decode(text, &mut out, DecoderSpeed::FourBits).ok()?;
    Some(String::from_utf8_lossy(&out).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(text: &str) -> Vec<u8> {
        let text: String = text.split_whitespace().collect();
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn check(decoder: &mut Decoder, block: &str, expected: &[(&str, &str)], size: usize) {
        let fields = decoder.decode(&unhex(block)).unwrap();
        let fields: Vec<_> = fields
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        assert_eq!(fields, expected);
        assert_eq!(decoder.size, size);
    }

    #[test]
    fn decodes_the_examples_of_the_standard() {
        // RFC 7541, C.4: requests with Huffman coding.
        let mut decoder = Decoder::default();
        let start = [
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "www.example.com"),
        ];
        check(
            &mut decoder,
            "8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff",
            &start,
            57,
        );
        let second = [&start[..], &[("cache-control", "no-cache")]].concat();
        check(&mut decoder, "8286 84be 5886 a8eb 1064 9cbf", &second, 110);
        let third = [
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/index.html"),
            (":authority", "www.example.com"),
            ("custom-key", "custom-value"),
        ];
        let block = "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf";
        check(&mut decoder, block, &third, 164);
        // C.5: responses that push older entries out of a small table.
        let mut decoder = Decoder {
            limit: 256,
            ..Decoder::default()
        };
        let (date, place) = ("Mon, 21 Oct 2013 20:13:21 GMT", "https://www.example.com");
        let first = [
            (":status", "302"),
            ("cache-control", "private"),
            ("date", date),
            ("location", place),
        ];
        let block = "4803 3330 3258 0770 7269 7661 7465 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133 \
                     2032 303a 3133 3a32 3120 474d 546e 1768 7474 7073 3a2f 2f77 7777 2e65 7861 6d70 \
                     6c65 2e63 6f6d";
        check(&mut decoder, block, &first, 222);
        let second = [(":status", "307"), first[1], first[2], first[3]];
        check(&mut decoder, "4803 3330 37c1 c0bf", &second, 222);
    }

    #[test]
    fn malformed_blocks_are_refused() {
        for block in [
            "80",
            "ff ff ff ff ff ff",
            "40",
            "00 05 61",
            "be",
            "3f ff ff ff 7f",
            "00 81",
        ] {
            assert_eq!(Decoder::default().decode(&unhex(block)), None, "{block}");
        }
    }
}
