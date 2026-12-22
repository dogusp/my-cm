//! Strings and vectors with a maximum length that is enforced while decoding.
//!
//! A hostile peer controls the length prefixes of everything it sends. These types refuse a
//! length above their maximum before allocating for it, so the memory a decoded message can take
//! is fixed by its type, not by the peer.

use std::fmt;
use std::marker::PhantomData;
use std::ops::Deref;

use serde::de::{self, Deserialize, Deserializer, SeqAccess, Visitor};
use serde::ser::{Serialize, Serializer};

use crate::error::LengthError;

/// A UTF-8 string of at most `MAX` bytes.
///
/// The text may come from a compromised worker: show it as plain text, with control characters
/// made visible (DESIGN principle 7), never as markup.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct BoundedString<const MAX: usize>(String);

impl<const MAX: usize> BoundedString<MAX> {
    /// The maximum length in bytes.
    pub const MAX: usize = MAX;

    /// Wraps `value` if it is at most `MAX` bytes long.
    pub fn new(value: impl Into<String>) -> Result<Self, LengthError> {
        let value = value.into();
        if value.len() > MAX {
            return Err(LengthError {
                len: value.len(),
                max: MAX,
            });
        }
        Ok(Self(value))
    }

    /// Takes as much of `value` as fits in `MAX` bytes, cut at a character boundary. For messages
    /// whose text is informative, such as an error's detail, where a cut is better than nothing.
    pub fn truncating(value: &str) -> Self {
        let mut end = value.len().min(MAX);
        while !value.is_char_boundary(end) {
            // `end` > 0 here: index 0 is always a character boundary, so the loop stops there.
            end -= 1;
        }
        Self(value[..end].to_owned())
    }

    /// The string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The string, unwrapped.
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl<const MAX: usize> Deref for BoundedString<MAX> {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl<const MAX: usize> fmt::Debug for BoundedString<MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `{:?}` escapes control characters, so peer text cannot forge log lines.
        fmt::Debug::fmt(&self.0, f)
    }
}

impl<const MAX: usize> TryFrom<String> for BoundedString<MAX> {
    type Error = LengthError;

    fn try_from(value: String) -> Result<Self, LengthError> {
        Self::new(value)
    }
}

impl<const MAX: usize> TryFrom<&str> for BoundedString<MAX> {
    type Error = LengthError;

    fn try_from(value: &str) -> Result<Self, LengthError> {
        Self::new(value)
    }
}

impl<const MAX: usize> Serialize for BoundedString<MAX> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de, const MAX: usize> Deserialize<'de> for BoundedString<MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrVisitor<const MAX: usize>;

        impl<const MAX: usize> Visitor<'_> for StrVisitor<MAX> {
            type Value = BoundedString<MAX>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a string of at most {MAX} bytes")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                // The check comes before the copy: nothing is allocated for an oversize string.
                if value.len() > MAX {
                    return Err(E::invalid_length(value.len(), &self));
                }
                Ok(BoundedString(value.to_owned()))
            }
        }

        deserializer.deserialize_str(StrVisitor::<MAX>)
    }
}

/// A vector of at most `MAX` elements.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct BoundedVec<T, const MAX: usize>(Vec<T>);

impl<T, const MAX: usize> BoundedVec<T, MAX> {
    /// The maximum number of elements.
    pub const MAX: usize = MAX;

    /// Wraps `items` if there are at most `MAX` of them.
    pub fn new(items: Vec<T>) -> Result<Self, LengthError> {
        if items.len() > MAX {
            return Err(LengthError {
                len: items.len(),
                max: MAX,
            });
        }
        Ok(Self(items))
    }

    /// The elements.
    pub fn as_slice(&self) -> &[T] {
        &self.0
    }

    /// The elements, unwrapped.
    pub fn into_inner(self) -> Vec<T> {
        self.0
    }
}

impl<T, const MAX: usize> Default for BoundedVec<T, MAX> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T, const MAX: usize> Deref for BoundedVec<T, MAX> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T: fmt::Debug, const MAX: usize> fmt::Debug for BoundedVec<T, MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl<T, const MAX: usize> TryFrom<Vec<T>> for BoundedVec<T, MAX> {
    type Error = LengthError;

    fn try_from(items: Vec<T>) -> Result<Self, LengthError> {
        Self::new(items)
    }
}

impl<T: Serialize, const MAX: usize> Serialize for BoundedVec<T, MAX> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de, T: Deserialize<'de>, const MAX: usize> Deserialize<'de> for BoundedVec<T, MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SeqVisitor<T, const MAX: usize>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for SeqVisitor<T, MAX> {
            type Value = BoundedVec<T, MAX>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a sequence of at most {MAX} elements")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                // A stated length above the maximum is refused before anything is allocated.
                if let Some(hint) = seq.size_hint()
                    && hint > MAX
                {
                    return Err(de::Error::invalid_length(hint, &self));
                }
                // Allocate once, never grow: the stated length, or the maximum when the decoder
                // cannot vouch for one (postcard gives no hint when the input is shorter than the
                // stated length). Growing by doubling would briefly hold old and new storage,
                // up to one and a half times the bound.
                let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(MAX).min(MAX));
                while let Some(item) = seq.next_element()? {
                    if items.len() == MAX {
                        return Err(de::Error::invalid_length(MAX + 1, &self));
                    }
                    items.push(item);
                }
                Ok(BoundedVec(items))
            }
        }

        deserializer.deserialize_seq(SeqVisitor::<T, MAX>(PhantomData))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Short = BoundedString<4>;
    type Few = BoundedVec<u8, 3>;

    #[test]
    fn string_within_bound_is_kept() {
        assert_eq!(
            Short::new("abcd").map(|s| s.into_inner()),
            Ok("abcd".to_owned())
        );
    }

    #[test]
    fn string_over_bound_is_refused() {
        assert_eq!(Short::new("abcde"), Err(LengthError { len: 5, max: 4 }));
    }

    #[test]
    fn truncating_cuts_at_a_character_boundary() {
        // "ééé" is six bytes; four bytes hold two characters, never half of one.
        assert_eq!(Short::truncating("ééé").as_str(), "éé");
        assert_eq!(BoundedString::<3>::truncating("ééé").as_str(), "é");
        assert_eq!(BoundedString::<1>::truncating("é").as_str(), "");
        assert_eq!(Short::truncating("ab").as_str(), "ab");
    }

    #[test]
    fn decoding_enforces_the_string_bound() {
        let ok = postcard::to_allocvec("abcd").ok();
        let long = postcard::to_allocvec("abcde").ok();
        assert!(ok.is_some_and(|b| postcard::from_bytes::<Short>(&b).is_ok()));
        assert!(long.is_some_and(|b| postcard::from_bytes::<Short>(&b).is_err()));
    }

    #[test]
    fn decoding_enforces_the_vec_bound() {
        let ok = postcard::to_allocvec(&vec![1u8, 2, 3]).ok();
        let long = postcard::to_allocvec(&vec![1u8, 2, 3, 4]).ok();
        assert_eq!(
            ok.and_then(|b| postcard::from_bytes::<Few>(&b).ok()),
            Few::new(vec![1, 2, 3]).ok()
        );
        assert!(long.is_some_and(|b| postcard::from_bytes::<Few>(&b).is_err()));
    }

    #[test]
    fn a_huge_stated_length_is_refused_without_allocating() {
        // Length prefix u64::MAX as a varint, then nothing.
        let mut bytes = vec![0xff; 9];
        bytes.push(0x01);
        assert!(postcard::from_bytes::<Few>(&bytes).is_err());
        assert!(postcard::from_bytes::<Short>(&bytes).is_err());
    }

    #[test]
    fn vec_bound_on_construction() {
        assert_eq!(Few::new(vec![0; 4]), Err(LengthError { len: 4, max: 3 }));
        assert_eq!(Few::new(vec![0; 3]).map(|v| v.len()), Ok(3));
    }
}
