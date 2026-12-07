//! MessagePack framing and tolerant decoding helpers (WIRE.md "Strings").

use crate::error::{RpcError, clip};
use rmpv::Value;

/// Encode `[method, args...]` as one MessagePack array.
pub fn encode_request(method: &str, args: &[Value]) -> Result<Vec<u8>, RpcError> {
    let mut items = Vec::with_capacity(args.len() + 1);
    items.push(Value::from(method));
    items.extend(args.iter().cloned());
    let mut out = Vec::new();
    rmpv::encode::write_value(&mut out, &Value::Array(items))
        .map_err(|e| RpcError::decode(method, format!("encode: {e}")))?;
    Ok(out)
}

/// Most msgpack values (scalars, containers, map keys) one response may contain.
/// `rmpv` turns every 1-byte nil/fixint into a ~32-byte `Value`, so the byte cap alone does not
/// bound memory.
pub const MAX_VALUES: usize = 1_000_000;
/// Deepest array/map nesting accepted in a response.
pub const MAX_DEPTH: usize = 64;

/// Walk the msgpack header structure of the first value in `b` without building anything and
/// enforce [`MAX_VALUES`] / [`MAX_DEPTH`].
fn check_limits(b: &[u8]) -> Result<(), String> {
    let mut pos = 0usize;
    let mut count = 0usize;
    // Children still to read, per open container.
    let mut open: Vec<usize> = Vec::new();
    let truncated = || "truncated message".to_owned();
    loop {
        let m = *b.get(pos).ok_or_else(truncated)?;
        pos += 1;
        count += 1;
        if count > MAX_VALUES {
            return Err(format!("more than {MAX_VALUES} values"));
        }
        // Big-endian length field of `n` bytes, then `extra` payload bytes after it.
        let mut len = |n: usize| -> Result<usize, String> {
            let f = b.get(pos..pos + n).ok_or_else(truncated)?;
            pos += n;
            Ok(f.iter().fold(0usize, |a, &x| (a << 8) | usize::from(x)))
        };
        // (container children, bytes to skip)
        let (children, skip) = match m {
            0x00..=0x7f | 0xc0 | 0xc2 | 0xc3 | 0xe0..=0xff => (0, 0),
            0x80..=0x8f => (2 * usize::from(m & 0x0f), 0),
            0x90..=0x9f => (usize::from(m & 0x0f), 0),
            0xa0..=0xbf => (0, usize::from(m & 0x1f)),
            0xc1 => return Err("invalid marker 0xc1".to_owned()),
            0xc4 | 0xd9 => (0, len(1)?),
            0xc5 | 0xda => (0, len(2)?),
            0xc6 | 0xdb => (0, len(4)?),
            0xc7 => (0, len(1)? + 1),
            0xc8 => (0, len(2)? + 1),
            0xc9 => (0, len(4)?.checked_add(1).ok_or_else(truncated)?),
            0xca | 0xce | 0xd2 => (0, 4),
            0xcb | 0xcf | 0xd3 => (0, 8),
            0xcc | 0xd0 => (0, 1),
            0xcd | 0xd1 => (0, 2),
            0xd4 => (0, 2),
            0xd5 => (0, 3),
            0xd6 => (0, 5),
            0xd7 => (0, 9),
            0xd8 => (0, 17),
            0xdc => (len(2)?, 0),
            0xdd => (len(4)?, 0),
            0xde => (len(2)?.saturating_mul(2), 0),
            0xdf => (len(4)?.saturating_mul(2), 0),
        };
        pos = pos
            .checked_add(skip)
            .filter(|&p| p <= b.len())
            .ok_or_else(truncated)?;
        if children > 0 {
            if open.len() >= MAX_DEPTH {
                return Err(format!("nesting deeper than {MAX_DEPTH}"));
            }
            // A declared count that cannot fit in what is left (>= 1 byte per child) is bogus.
            if children > b.len() - pos {
                return Err(truncated());
            }
            open.push(children);
            continue;
        }
        // A value finished: close every container it completes.
        loop {
            match open.last_mut() {
                None => return Ok(()),
                Some(n) if *n > 1 => {
                    *n -= 1;
                    break;
                }
                Some(_) => {
                    open.pop();
                }
            }
        }
    }
}

/// Decode one MessagePack value from a response body, refusing hostile shapes (see
/// [`MAX_VALUES`], [`MAX_DEPTH`]) before any `Value` is allocated.
pub fn decode_body(method: &str, bytes: &[u8]) -> Result<Value, RpcError> {
    check_limits(bytes).map_err(|e| RpcError::decode(method, format!("body: {e}")))?;
    let mut rd = bytes;
    rmpv::decode::read_value(&mut rd).map_err(|e| RpcError::decode(method, format!("body: {e}")))
}

/// String content of a msgpack str or bin (bin decoded as lossy UTF-8).
pub fn as_text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.as_str().map_or_else(
            || String::from_utf8_lossy(s.as_bytes()).into_owned(),
            str::to_owned,
        )),
        Value::Binary(b) => Some(String::from_utf8_lossy(b).into_owned()),
        _ => None,
    }
}

/// Look up `key` in a map whose keys may be str or bin.
pub fn map_get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    match v {
        Value::Map(m) => m
            .iter()
            .find(|(k, _)| as_text(k).as_deref() == Some(key))
            .map(|(_, val)| val),
        _ => None,
    }
}

/// Recursively turn every bin into a (lossy UTF-8) str and every map key into a str.
pub fn normalize(v: Value) -> Value {
    match v {
        Value::Binary(b) => Value::from(String::from_utf8_lossy(&b).into_owned()),
        Value::Array(a) => Value::Array(a.into_iter().map(normalize).collect()),
        Value::Map(m) => Value::Map(
            m.into_iter()
                .map(|(k, val)| (normalize_key(k), normalize(val)))
                .collect(),
        ),
        other => other,
    }
}

fn normalize_key(k: Value) -> Value {
    match k {
        Value::String(_) => k,
        Value::Binary(_) => Value::from(as_text(&k).unwrap_or_default()),
        other => Value::from(other.to_string()),
    }
}

/// If `v` is a server error map (`"error": true`), turn it into the matching `RpcError`.
pub fn check_error(method: &str, v: &Value) -> Result<(), RpcError> {
    if map_get(v, "error") != Some(&Value::Boolean(true)) {
        return Ok(());
    }
    let text = |k| map_get(v, k).and_then(as_text).unwrap_or_default();
    let (class, message) = (text("error_class"), text("error_message"));
    if method == "auth.login" {
        return Err(RpcError::AuthFailed);
    }
    if message
        .to_ascii_lowercase()
        .contains("invalid authentication token")
    {
        return Err(RpcError::InvalidToken {
            method: method.to_owned(),
        });
    }
    Err(RpcError::Server {
        method: method.to_owned(),
        class: clip(&class),
        message: clip(&message),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bin(s: &str) -> Value {
        Value::Binary(s.as_bytes().to_vec())
    }

    #[test]
    fn map_get_accepts_str_and_bin_keys() {
        let v = Value::Map(vec![
            (bin("a"), Value::from(1)),
            (Value::from("b"), Value::from(2)),
        ]);
        assert_eq!(map_get(&v, "a"), Some(&Value::from(1)));
        assert_eq!(map_get(&v, "b"), Some(&Value::from(2)));
        assert_eq!(map_get(&v, "c"), None);
    }

    #[test]
    fn normalize_converts_bin_and_int_keys() {
        let v = Value::Map(vec![
            (bin("k"), bin("v")),
            (
                Value::from(7),
                Value::Array(vec![bin("x"), Value::Binary(vec![0xff])]),
            ),
        ]);
        let n = normalize(v);
        assert_eq!(map_get(&n, "k"), Some(&Value::from("v")));
        let arr = map_get(&n, "7");
        assert_eq!(
            arr,
            Some(&Value::Array(vec![
                Value::from("x"),
                Value::from("\u{fffd}")
            ]))
        );
    }

    #[test]
    fn request_roundtrip() {
        let bytes = encode_request("core.version", &[Value::from("tok")]).unwrap();
        let v = decode_body("core.version", &bytes).unwrap();
        assert_eq!(
            v,
            Value::Array(vec![Value::from("core.version"), Value::from("tok")])
        );
        assert!(decode_body("m", &[0x92, 0x01]).is_err());
    }

    fn nested(depth: usize) -> Vec<u8> {
        let mut b = vec![0x91; depth];
        b.push(0xc0);
        b
    }

    #[test]
    fn hostile_shapes_are_refused_before_allocation() {
        // 16 MiB array of nils: header (array32) + 1-byte nils.
        let total = 16 * 1024 * 1024;
        let mut b = vec![0xdd];
        b.extend_from_slice(&u32::try_from(total - 5).unwrap().to_be_bytes());
        b.resize(total, 0xc0);
        let e = decode_body("m", &b).unwrap_err();
        assert!(e.to_string().contains("more than"), "{e}");
        // declared count far beyond the data
        let e = decode_body("m", &[0xdd, 0xff, 0xff, 0xff, 0xff, 0xc0]).unwrap_err();
        assert!(matches!(e, RpcError::Decode { .. }));
        // nesting
        assert!(decode_body("m", &nested(MAX_DEPTH)).is_ok());
        let e = decode_body("m", &nested(MAX_DEPTH + 1)).unwrap_err();
        assert!(e.to_string().contains("nesting"), "{e}");
        let e = decode_body("m", &nested(100_000)).unwrap_err();
        assert!(e.to_string().contains("nesting"), "{e}");
    }

    #[test]
    fn legit_large_responses_still_decode() {
        let names: Vec<Value> = (0..20_000)
            .map(|i| Value::from(format!("exploit/windows/smb/module_{i}")))
            .collect();
        let v = Value::Map(vec![(Value::from("modules"), Value::Array(names))]);
        let mut b = Vec::new();
        rmpv::encode::write_value(&mut b, &v).unwrap();
        assert_eq!(decode_body("module.exploits", &b).unwrap(), v);
        // every marker kind passes the scanner and agrees with rmpv
        let mixed = Value::Array(vec![
            Value::from(1),
            Value::from(-200),
            Value::from(70_000u32),
            Value::from(1.5f32),
            Value::from(2.5f64),
            Value::Nil,
            Value::Boolean(true),
            Value::from("s".repeat(40)),
            Value::Binary(vec![0; 300]),
            Value::Ext(5, vec![1, 2, 3]),
            Value::Ext(1, vec![9]),
            Value::Map(vec![(Value::from("k"), Value::Array(vec![]))]),
        ]);
        let mut b = Vec::new();
        rmpv::encode::write_value(&mut b, &mixed).unwrap();
        assert_eq!(decode_body("m", &b).unwrap(), mixed);
    }

    fn err_map(msg: &str, key_bin: bool) -> Value {
        let k = |s: &str| if key_bin { bin(s) } else { Value::from(s) };
        Value::Map(vec![
            (k("error"), Value::Boolean(true)),
            (k("error_class"), bin("Msf::RPC::Exception")),
            (k("error_message"), bin(msg)),
        ])
    }

    #[test]
    fn error_maps_decode() {
        assert!(check_error("m", &Value::Map(vec![])).is_ok());
        for key_bin in [false, true] {
            match check_error("db.hosts", &err_map("boom", key_bin)) {
                Err(RpcError::Server {
                    method,
                    class,
                    message,
                }) => {
                    assert_eq!(method, "db.hosts");
                    assert_eq!(class, "Msf::RPC::Exception");
                    assert_eq!(message, "boom");
                }
                other => panic!("unexpected {other:?}"),
            }
            assert!(matches!(
                check_error(
                    "db.hosts",
                    &err_map("Invalid Authentication Token", key_bin)
                ),
                Err(RpcError::InvalidToken { .. })
            ));
            assert!(matches!(
                check_error("auth.login", &err_map("Login Failed", key_bin)),
                Err(RpcError::AuthFailed)
            ));
        }
    }
}
