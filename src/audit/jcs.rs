use serde_json::Value;

pub fn canonicalize(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode(value, &mut out);
    out
}
fn encode(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Object(map) => {
            let mut keys: Vec<_> = map.keys().collect();
            keys.sort_unstable_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push(b'{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, key).unwrap();
                out.push(b':');
                encode(&map[key], out);
            }
            out.push(b'}');
        }
        Value::Array(values) => {
            out.push(b'[');
            for (i, item) in values.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                encode(item, out);
            }
            out.push(b']');
        }
        Value::Number(n) => {
            // Integers must keep full 64-bit precision. Casting through f64
            // drops the low bits of values such as `timestamp_ns` (> 2^53)
            // and would let distinct audit leaves share a canonical form.
            if let Some(u) = n.as_u64() {
                out.extend(u.to_string().bytes());
                return;
            }
            if let Some(i) = n.as_i64() {
                out.extend(i.to_string().bytes());
                return;
            }
            let x = n.as_f64().unwrap();
            if x == 0.0 {
                out.push(b'0');
                return;
            }
            // Use serde_json's shortest round-tripping binary64 significand,
            // then apply ECMAScript's fixed/scientific notation boundaries.
            if x.is_sign_negative() {
                out.push(b'-');
            }
            let s = serde_json::to_string(&x.abs()).unwrap();
            let (mantissa, exp) = s
                .split_once('e')
                .map_or((s.as_str(), 0), |(m, e)| (m, e.parse::<i32>().unwrap()));
            let digits = mantissa.replace('.', "");
            let pos = mantissa.find('.').unwrap_or(mantissa.len()) as i32 + exp
                - (digits.len() - digits.trim_start_matches('0').len()) as i32;
            let d = digits.trim_matches('0');
            if !(-5..=21).contains(&pos) {
                out.push(d.as_bytes()[0]);
                if d.len() > 1 {
                    out.push(b'.');
                    out.extend(&d.as_bytes()[1..]);
                }
                out.extend(format!("e{:+}", pos - 1).bytes());
            } else if pos <= 0 {
                out.extend(b"0.");
                out.extend(std::iter::repeat_n(b'0', (-pos) as usize));
                out.extend(d.bytes());
            } else {
                let p = pos as usize;
                out.extend(&d.as_bytes()[..p.min(d.len())]);
                if p < d.len() {
                    out.push(b'.');
                    out.extend(&d.as_bytes()[p..]);
                } else {
                    out.extend(std::iter::repeat_n(b'0', p - d.len()));
                }
            }
        }
        _ => serde_json::to_writer(out, v).unwrap(),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn appendix_b_numbers() {
        for (bits, text) in [
            (0x8000000000000000, "0"),
            (0x7fefffffffffffff, "1.7976931348623157e+308"),
            (0x4340000000000000, "9007199254740992"),
            (0x4430000000000000, "295147905179352830000"),
            (0x44b52d02c7e14af5, "9.999999999999997e+22"),
            (0x44b52d02c7e14af6, "1e+23"),
            (0x44b52d02c7e14af7, "1.0000000000000001e+23"),
            (0x3eb0c6f7a0b5ed8c, "9.999999999999997e-7"),
            (0x3eb0c6f7a0b5ed8d, "0.000001"),
            (0x43143ff3c1cb0959, "1424953923781206.2"),
        ] {
            assert_eq!(
                canonicalize(&Value::from(f64::from_bits(bits))),
                text.as_bytes(),
                "{bits:x}"
            );
        }
    }
    #[test]
    fn rfc8785() {
        let input = r#"[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001,-0.0,1e-6,1e20,1e21,5e-324]"#;
        assert_eq!(canonicalize(&serde_json::from_str(input).unwrap()),b"[333333333.3333333,1e+30,4.5,0.002,1e-27,0,0.000001,100000000000000000000,1e+21,5e-324]");
        let obj = serde_json::json!({"דּ":1,"😀":2,"€":3,"ö":4,"1":5,"\r":6,"\u{80}":7});
        assert_eq!(
            String::from_utf8(canonicalize(&obj)).unwrap(),
            r#"{"\r":6,"1":5,"":7,"ö":4,"€":3,"😀":2,"דּ":1}"#
        );
        assert_eq!(
            canonicalize(&Value::from("\u{f}\n/\"")),
            br#""\u000f\n/\"""#
        );
    }
    #[test]
    fn large_u64_keeps_distinct_canonical_forms() {
        let a = serde_json::json!({"timestamp_ns": 1_767_000_000_000_000_001u64});
        let b = serde_json::json!({"timestamp_ns": 1_767_000_000_000_000_002u64});
        let ca = canonicalize(&a);
        let cb = canonicalize(&b);
        assert_ne!(ca, cb);
        assert_eq!(
            String::from_utf8(ca).unwrap(),
            r#"{"timestamp_ns":1767000000000000001}"#
        );
        assert_eq!(
            String::from_utf8(cb).unwrap(),
            r#"{"timestamp_ns":1767000000000000002}"#
        );
        let max = serde_json::json!({"n": u64::MAX});
        assert_eq!(
            String::from_utf8(canonicalize(&max)).unwrap(),
            format!(r#"{{"n":{}}}"#, u64::MAX)
        );
        let min = serde_json::json!({"n": i64::MIN});
        assert_eq!(
            String::from_utf8(canonicalize(&min)).unwrap(),
            format!(r#"{{"n":{}}}"#, i64::MIN)
        );
    }
}
