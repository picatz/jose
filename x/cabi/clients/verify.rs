use std::{fs, str};

const REJECTED: i32 = -3;
const MAX: usize = 16384;

#[link(name = "jose")]
unsafe extern "C" {
    fn jose_v1_new(
        key: *const u8,
        key_len: usize,
        issuer: *const u8,
        issuer_len: usize,
        audience: *const u8,
        audience_len: usize,
    ) -> i64;
    fn jose_v1_subject(h: i64, token: *const u8, len: usize, out: *mut u8, capacity: usize) -> i32;
    fn jose_v1_close(h: i64) -> i32;
}

mod jose {
    use super::*;

    // Own one handle. Sharing &Verifier is safe because v1 allows concurrent calls.
    pub struct Verifier(i64);

    impl Verifier {
        pub fn new(key: &[u8; 32], issuer: &str, audience: &str) -> Result<Self, i64> {
            // SAFETY: All inputs live through this call and the ABI copies them.
            let h = unsafe {
                jose_v1_new(
                    key.as_ptr(),
                    key.len(),
                    issuer.as_ptr(),
                    issuer.len(),
                    audience.as_ptr(),
                    audience.len(),
                )
            };
            if h > 0 { Ok(Self(h)) } else { Err(h) }
        }

        pub fn subject(&self, token: &[u8]) -> Result<Option<String>, i32> {
            let mut out = [0; MAX];
            // SAFETY: The output is private, writable and separate from token.
            // The borrow of self prevents Drop during this call.
            let n = unsafe {
                jose_v1_subject(
                    self.0,
                    token.as_ptr(),
                    token.len(),
                    out.as_mut_ptr(),
                    out.len(),
                )
            };
            match n {
                REJECTED => Ok(None),
                1.. => Ok(Some(
                    str::from_utf8(&out[..n as usize])
                        .expect("ABI guarantees UTF-8")
                        .to_owned(),
                )),
                _ => Err(n),
            }
        }
    }

    impl Drop for Verifier {
        fn drop(&mut self) {
            // SAFETY: Our private handle has one owner and no public close.
            unsafe {
                jose_v1_close(self.0);
            }
        }
    }
}

fn main() {
    let key: [u8; 32] = fs::read("build/key").unwrap().try_into().unwrap();
    let v = jose::Verifier::new(&key, "https://issuer.example", "orders").unwrap();
    let tokens = fs::read_to_string("build/tokens").unwrap();
    let mut lines = tokens.lines();
    let valid = lines.next().unwrap().as_bytes();
    assert_eq!(v.subject(valid).unwrap().as_deref(), Some("Zoë"));
    for token in lines {
        assert_eq!(v.subject(token.as_bytes()).unwrap(), None);
    }
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| assert_eq!(v.subject(valid).unwrap().as_deref(), Some("Zoë")));
        }
    });
}
