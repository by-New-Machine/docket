//! A parsed JSON value loses duplicate object names. Check the original tool envelope
//! before relying on its status or identifiers, without retaining its contents.
use std::collections::HashSet;
use std::fmt;

use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};

#[must_use]
pub fn unambiguous(json: &[u8]) -> bool {
    serde_json::from_slice::<UniqueKeys>(json).is_ok()
}

struct UniqueKeys;

impl<'de> Deserialize<'de> for UniqueKeys {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(Self)
    }
}

impl<'de> Visitor<'de> for UniqueKeys {
    type Value = Self;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON without duplicate keys")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self, A::Error> {
        let mut keys = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !keys.insert(key) {
                return Err(A::Error::custom("ambiguous tool record"));
            }
            map.next_value::<Self>()?;
        }
        Ok(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self, A::Error> {
        while seq.next_element::<Self>()?.is_some() {}
        Ok(self)
    }

    fn visit_unit<E>(self) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_bool<E>(self, _: bool) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_str<E>(self, _: &str) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_i64<E>(self, _: i64) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_u64<E>(self, _: u64) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self, E> {
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::unambiguous;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn duplicate_detection_uses_decoded_keys_and_object_scope(
            name in "[a-z_][a-z0-9_]{0,20}", a in any::<i64>(), b in any::<i64>()
        ) {
            let escaped = format!(r"\u{:04x}{}", name.as_bytes()[0], &name[1..]);
            let separate = format!(r#"[{{"{name}":{a}}},{{"{escaped}":{b}}}]"#);
            let duplicate = format!(r#"[{{"{name}":{a},"{escaped}":{b}}}]"#);
            prop_assert!(unambiguous(separate.as_bytes()));
            prop_assert!(!unambiguous(duplicate.as_bytes()));
        }
    }
}
