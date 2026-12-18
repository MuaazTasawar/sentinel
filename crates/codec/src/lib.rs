//! The binary encoding Sentinel stores and sends: Raft log records and
//! membership commands, state machine commands, snapshot images, the sealed
//! keyring, envelopes, the unseal canary, key shares and seal commands.
//!
//! Up to phase 51 this was `bincode` 1.x, which is unmaintained. This crate
//! writes and reads exactly the bytes `bincode` 1.x did with fixed-width
//! integers and little-endian order (the only configuration Sentinel ever
//! used), so everything already on disk or in flight stays readable and
//! nothing needs migrating. The format, for each part of serde's data model:
//!
//! | value | bytes |
//! |---|---|
//! | `bool` | one byte, 0 or 1 (anything else is refused) |
//! | integers, floats | fixed width, little-endian (`u8` one byte, `u64` eight, `u128` sixteen) |
//! | `char` | its UTF-8 bytes, no length |
//! | string, bytes | length as `u64`, then the bytes (a string must be UTF-8) |
//! | `Option` | 0 for `None`; 1, then the value, for `Some` |
//! | unit, unit struct | nothing |
//! | newtype struct | the value |
//! | sequence, map | length as `u64`, then each element (key, then value) |
//! | tuple, array, struct | each element or field in order, no length, no names |
//! | enum variant | its index as `u32`, then its contents as above |
//!
//! The format does not describe itself, so `deserialize_any` (and with it
//! `#[serde(untagged)]`, `#[serde(flatten)]` and the like) is not supported.
//! A length is never trusted before the bytes it promises are there, so a
//! hostile length cannot make a decoder allocate more than its input.

use std::fmt;

use serde::Deserialize;
use serde::de::{self, DeserializeSeed, IntoDeserializer, Visitor};
use serde::ser::{self, Serialize};

/// Why something could not be encoded or decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

impl Error {
    fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }

    fn limit() -> Self {
        Self::new("the size limit was reached")
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl ser::Error for Error {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self::new(msg.to_string())
    }
}

impl de::Error for Error {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self::new(msg.to_string())
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Encodes `value`, with no size limit.
pub fn serialize<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
    Options::new().serialize(value)
}

/// Decodes one value from the start of `bytes`, with no size limit; bytes
/// after it are allowed and ignored (as `bincode::deserialize` did).
pub fn deserialize<'de, T: Deserialize<'de>>(bytes: &'de [u8]) -> Result<T> {
    Options::new().deserialize(bytes)
}

/// A size limit and what to do with bytes after the value. The default has
/// no limit and allows trailing bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Options {
    limit: Option<u64>,
    reject_trailing: bool,
}

impl Options {
    pub const fn new() -> Self {
        Self {
            limit: None,
            reject_trailing: false,
        }
    }

    /// Refuses to encode a value longer than `limit` bytes, and to decode one
    /// that would take more than `limit` bytes of the input.
    pub const fn with_limit(mut self, limit: u64) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Decoding fails if any input is left after the value.
    pub const fn reject_trailing_bytes(mut self) -> Self {
        self.reject_trailing = true;
        self
    }

    /// Decoding ignores any input left after the value.
    pub const fn allow_trailing_bytes(mut self) -> Self {
        self.reject_trailing = false;
        self
    }

    pub fn serialize<T: Serialize + ?Sized>(&self, value: &T) -> Result<Vec<u8>> {
        let mut ser = Serializer { out: Vec::new() };
        value.serialize(&mut ser)?;
        if self.limit.is_some_and(|limit| ser.out.len() as u64 > limit) {
            return Err(Error::limit());
        }
        Ok(ser.out)
    }

    pub fn deserialize<'de, T: Deserialize<'de>>(&self, bytes: &'de [u8]) -> Result<T> {
        let mut de = Deserializer {
            input: bytes,
            budget: self.limit.unwrap_or(u64::MAX),
        };
        let value = T::deserialize(&mut de)?;
        if self.reject_trailing && !de.input.is_empty() {
            return Err(Error::new(format!(
                "{} bytes follow the value",
                de.input.len()
            )));
        }
        Ok(value)
    }
}

// ---------------------------------------------------------------- encoding

struct Serializer {
    out: Vec<u8>,
}

impl Serializer {
    fn len(&mut self, len: usize) {
        self.out.extend_from_slice(&(len as u64).to_le_bytes());
    }

    fn variant(&mut self, index: u32) {
        self.out.extend_from_slice(&index.to_le_bytes());
    }
}

fn length_needed() -> Error {
    Error::new("a sequence or map must say its length before its elements")
}

impl ser::Serializer for &mut Serializer {
    type Ok = ();
    type Error = Error;
    type SerializeSeq = Self;
    type SerializeTuple = Self;
    type SerializeTupleStruct = Self;
    type SerializeTupleVariant = Self;
    type SerializeMap = Self;
    type SerializeStruct = Self;
    type SerializeStructVariant = Self;

    fn is_human_readable(&self) -> bool {
        false
    }

    fn serialize_bool(self, v: bool) -> Result<()> {
        self.out.push(u8::from(v));
        Ok(())
    }
    fn serialize_i8(self, v: i8) -> Result<()> {
        self.out.extend_from_slice(&v.to_le_bytes());
        Ok(())
    }
    fn serialize_i16(self, v: i16) -> Result<()> {
        self.out.extend_from_slice(&v.to_le_bytes());
        Ok(())
    }
    fn serialize_i32(self, v: i32) -> Result<()> {
        self.out.extend_from_slice(&v.to_le_bytes());
        Ok(())
    }
    fn serialize_i64(self, v: i64) -> Result<()> {
        self.out.extend_from_slice(&v.to_le_bytes());
        Ok(())
    }
    fn serialize_i128(self, v: i128) -> Result<()> {
        self.out.extend_from_slice(&v.to_le_bytes());
        Ok(())
    }
    fn serialize_u8(self, v: u8) -> Result<()> {
        self.out.push(v);
        Ok(())
    }
    fn serialize_u16(self, v: u16) -> Result<()> {
        self.out.extend_from_slice(&v.to_le_bytes());
        Ok(())
    }
    fn serialize_u32(self, v: u32) -> Result<()> {
        self.out.extend_from_slice(&v.to_le_bytes());
        Ok(())
    }
    fn serialize_u64(self, v: u64) -> Result<()> {
        self.out.extend_from_slice(&v.to_le_bytes());
        Ok(())
    }
    fn serialize_u128(self, v: u128) -> Result<()> {
        self.out.extend_from_slice(&v.to_le_bytes());
        Ok(())
    }
    fn serialize_f32(self, v: f32) -> Result<()> {
        self.out.extend_from_slice(&v.to_le_bytes());
        Ok(())
    }
    fn serialize_f64(self, v: f64) -> Result<()> {
        self.out.extend_from_slice(&v.to_le_bytes());
        Ok(())
    }
    fn serialize_char(self, v: char) -> Result<()> {
        self.out
            .extend_from_slice(v.encode_utf8(&mut [0; 4]).as_bytes());
        Ok(())
    }
    fn serialize_str(self, v: &str) -> Result<()> {
        self.serialize_bytes(v.as_bytes())
    }
    fn serialize_bytes(self, v: &[u8]) -> Result<()> {
        self.len(v.len());
        self.out.extend_from_slice(v);
        Ok(())
    }
    fn serialize_none(self) -> Result<()> {
        self.out.push(0);
        Ok(())
    }
    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<()> {
        self.out.push(1);
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<()> {
        Ok(())
    }
    fn serialize_unit_struct(self, _name: &'static str) -> Result<()> {
        Ok(())
    }
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        index: u32,
        _variant: &'static str,
    ) -> Result<()> {
        self.variant(index);
        Ok(())
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<()> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _name: &'static str,
        index: u32,
        _variant: &'static str,
        value: &T,
    ) -> Result<()> {
        self.variant(index);
        value.serialize(self)
    }
    fn serialize_seq(self, len: Option<usize>) -> Result<Self> {
        self.len(len.ok_or_else(length_needed)?);
        Ok(self)
    }
    fn serialize_tuple(self, _len: usize) -> Result<Self> {
        Ok(self)
    }
    fn serialize_tuple_struct(self, _name: &'static str, _len: usize) -> Result<Self> {
        Ok(self)
    }
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self> {
        self.variant(index);
        Ok(self)
    }
    fn serialize_map(self, len: Option<usize>) -> Result<Self> {
        self.len(len.ok_or_else(length_needed)?);
        Ok(self)
    }
    fn serialize_struct(self, _name: &'static str, _len: usize) -> Result<Self> {
        Ok(self)
    }
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self> {
        self.variant(index);
        Ok(self)
    }
}

macro_rules! compound {
    ($($trait:ident :: $method:ident),*) => {$(
        impl ser::$trait for &mut Serializer {
            type Ok = ();
            type Error = Error;
            fn $method<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<()> {
                value.serialize(&mut **self)
            }
            fn end(self) -> Result<()> {
                Ok(())
            }
        }
    )*};
}
compound!(
    SerializeSeq::serialize_element,
    SerializeTuple::serialize_element,
    SerializeTupleStruct::serialize_field,
    SerializeTupleVariant::serialize_field
);

impl ser::SerializeMap for &mut Serializer {
    type Ok = ();
    type Error = Error;
    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<()> {
        key.serialize(&mut **self)
    }
    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<()> {
        value.serialize(&mut **self)
    }
    fn end(self) -> Result<()> {
        Ok(())
    }
}

impl ser::SerializeStruct for &mut Serializer {
    type Ok = ();
    type Error = Error;
    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        _key: &'static str,
        value: &T,
    ) -> Result<()> {
        value.serialize(&mut **self)
    }
    fn end(self) -> Result<()> {
        Ok(())
    }
}

impl ser::SerializeStructVariant for &mut Serializer {
    type Ok = ();
    type Error = Error;
    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        _key: &'static str,
        value: &T,
    ) -> Result<()> {
        value.serialize(&mut **self)
    }
    fn end(self) -> Result<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------- decoding

struct Deserializer<'de> {
    input: &'de [u8],
    /// How many more bytes the size limit lets this decoder take.
    budget: u64,
}

impl<'de> Deserializer<'de> {
    fn take(&mut self, n: usize) -> Result<&'de [u8]> {
        if n as u64 > self.budget {
            return Err(Error::limit());
        }
        if n > self.input.len() {
            return Err(Error::new("the input ends in the middle of a value"));
        }
        self.budget -= n as u64;
        let (taken, rest) = self.input.split_at(n);
        self.input = rest;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("take returns N bytes"))
    }

    fn len(&mut self) -> Result<usize> {
        let len = u64::from_le_bytes(self.array()?);
        usize::try_from(len).map_err(|_| Error::new(format!("a length of {len} does not fit")))
    }

    fn sized(&mut self) -> Result<&'de [u8]> {
        let len = self.len()?;
        self.take(len)
    }
}

fn not_self_describing() -> Error {
    Error::new("this format does not describe itself: deserialize_any is not supported")
}

macro_rules! number {
    ($($method:ident => $visit:ident, $ty:ty;)*) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
            visitor.$visit(<$ty>::from_le_bytes(self.array()?))
        }
    )*};
}

impl<'de> de::Deserializer<'de> for &mut Deserializer<'de> {
    type Error = Error;

    fn is_human_readable(&self) -> bool {
        false
    }

    fn deserialize_any<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value> {
        Err(not_self_describing())
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        match self.array::<1>()?[0] {
            0 => visitor.visit_bool(false),
            1 => visitor.visit_bool(true),
            b => Err(Error::new(format!("{b} is not a bool"))),
        }
    }

    number! {
        deserialize_i8 => visit_i8, i8;
        deserialize_i16 => visit_i16, i16;
        deserialize_i32 => visit_i32, i32;
        deserialize_i64 => visit_i64, i64;
        deserialize_i128 => visit_i128, i128;
        deserialize_u8 => visit_u8, u8;
        deserialize_u16 => visit_u16, u16;
        deserialize_u32 => visit_u32, u32;
        deserialize_u64 => visit_u64, u64;
        deserialize_u128 => visit_u128, u128;
        deserialize_f32 => visit_f32, f32;
        deserialize_f64 => visit_f64, f64;
    }

    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        let bad = || Error::new("not a valid char encoding");
        let first = self.array::<1>()?[0];
        let width = match first {
            0x00..=0x7F => 1,
            0xC2..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF4 => 4,
            _ => return Err(bad()),
        };
        let mut buf = [first, 0, 0, 0];
        buf[1..width].copy_from_slice(self.take(width - 1)?);
        let s = std::str::from_utf8(&buf[..width]).map_err(|_| bad())?;
        visitor.visit_char(s.chars().next().ok_or_else(bad)?)
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        let bytes = self.sized()?;
        let s = std::str::from_utf8(bytes)
            .map_err(|e| Error::new(format!("a string is not UTF-8: {e}")))?;
        visitor.visit_borrowed_str(s)
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.deserialize_str(visitor)
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_borrowed_bytes(self.sized()?)
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        self.deserialize_bytes(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        match self.array::<1>()?[0] {
            0 => visitor.visit_none(),
            1 => visitor.visit_some(self),
            t => Err(Error::new(format!("{t} is not an Option tag"))),
        }
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        visitor.visit_unit()
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value> {
        visitor.visit_unit()
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        let left = self.len()?;
        visitor.visit_seq(Elements { de: self, left })
    }

    fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value> {
        visitor.visit_seq(Elements {
            de: self,
            left: len,
        })
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value> {
        self.deserialize_tuple(len, visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        let left = self.len()?;
        visitor.visit_map(Elements { de: self, left })
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value> {
        self.deserialize_tuple(fields.len(), visitor)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value> {
        visitor.visit_enum(self)
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value> {
        Err(not_self_describing())
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value> {
        Err(not_self_describing())
    }
}

/// The elements of a sequence, tuple, struct or map, `left` still to come.
struct Elements<'a, 'de> {
    de: &'a mut Deserializer<'de>,
    left: usize,
}

impl Elements<'_, '_> {
    /// Never more than the input could hold, whatever a length says: a hint
    /// is what a collection preallocates.
    fn hint(&self) -> Option<usize> {
        Some(self.left.min(self.de.input.len()))
    }
}

impl<'de> de::SeqAccess<'de> for Elements<'_, 'de> {
    type Error = Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>> {
        if self.left == 0 {
            return Ok(None);
        }
        self.left -= 1;
        seed.deserialize(&mut *self.de).map(Some)
    }

    fn size_hint(&self) -> Option<usize> {
        self.hint()
    }
}

impl<'de> de::MapAccess<'de> for Elements<'_, 'de> {
    type Error = Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>> {
        if self.left == 0 {
            return Ok(None);
        }
        self.left -= 1;
        seed.deserialize(&mut *self.de).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value> {
        seed.deserialize(&mut *self.de)
    }

    fn size_hint(&self) -> Option<usize> {
        self.hint()
    }
}

impl<'de> de::EnumAccess<'de> for &mut Deserializer<'de> {
    type Error = Error;
    type Variant = Self;

    fn variant_seed<V: DeserializeSeed<'de>>(self, seed: V) -> Result<(V::Value, Self)> {
        let index = u32::from_le_bytes(self.array()?);
        let value = seed.deserialize(IntoDeserializer::<Error>::into_deserializer(index))?;
        Ok((value, self))
    }
}

impl<'de> de::VariantAccess<'de> for &mut Deserializer<'de> {
    type Error = Error;

    fn unit_variant(self) -> Result<()> {
        Ok(())
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value> {
        seed.deserialize(self)
    }

    fn tuple_variant<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value> {
        de::Deserializer::deserialize_tuple(self, len, visitor)
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value> {
        de::Deserializer::deserialize_tuple(self, fields.len(), visitor)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Serialize, Serializer as _};

    use super::*;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Unit;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Pair(u16, bool);

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    enum Shape {
        Empty,
        One(u8),
        Two(u8, u8),
        Named { a: Option<u8>, b: String },
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Record {
        term: u64,
        name: String,
        data: Vec<u8>,
        nonce: [u8; 3],
        maybe: Option<u32>,
        shapes: Vec<Shape>,
    }

    fn round_trip<T>(value: &T, bytes: &[u8])
    where
        T: Serialize + for<'de> Deserialize<'de> + PartialEq + std::fmt::Debug,
    {
        assert_eq!(serialize(value).unwrap(), bytes, "encoding of {value:?}");
        assert_eq!(&deserialize::<T>(bytes).unwrap(), value);
    }

    /// The bytes bincode 1.x wrote (fixed-width integers, little-endian):
    /// every shape Sentinel stores, spelled out.
    #[test]
    fn every_shape_is_written_as_bincode_1_wrote_it() {
        round_trip(&true, &[1]);
        round_trip(&0x0102_0304u32, &[4, 3, 2, 1]);
        round_trip(&-2i16, &[0xFE, 0xFF]);
        round_trip(&1u128, &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        round_trip(&1.5f64, &1.5f64.to_le_bytes());
        round_trip(&'é', &[0xC3, 0xA9]);
        round_trip(&"hi".to_string(), &[2, 0, 0, 0, 0, 0, 0, 0, b'h', b'i']);
        round_trip(&vec![7u8, 8], &[2, 0, 0, 0, 0, 0, 0, 0, 7, 8]);
        round_trip(&[1u8, 2, 3], &[1, 2, 3]);
        round_trip(&None::<u8>, &[0]);
        round_trip(&Some(5u8), &[1, 5]);
        round_trip(&(), &[]);
        round_trip(&Unit, &[]);
        round_trip(&Pair(1, true), &[1, 0, 1]);
        round_trip(&Shape::Empty, &[0, 0, 0, 0]);
        round_trip(&Shape::One(9), &[1, 0, 0, 0, 9]);
        round_trip(&Shape::Two(1, 2), &[2, 0, 0, 0, 1, 2]);
        round_trip(
            &Shape::Named {
                a: Some(3),
                b: "x".into(),
            },
            &[3, 0, 0, 0, 1, 3, 1, 0, 0, 0, 0, 0, 0, 0, b'x'],
        );
        round_trip(
            &BTreeMap::from([(1u8, 2u8), (3, 4)]),
            &[2, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4],
        );
        let record = Record {
            term: 2,
            name: "a".into(),
            data: vec![0xFF],
            nonce: [1, 2, 3],
            maybe: None,
            shapes: vec![Shape::One(4)],
        };
        let mut expected = vec![2, 0, 0, 0, 0, 0, 0, 0];
        expected.extend([1, 0, 0, 0, 0, 0, 0, 0, b'a']);
        expected.extend([1, 0, 0, 0, 0, 0, 0, 0, 0xFF]);
        expected.extend([1, 2, 3, 0]);
        expected.extend([1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 4]);
        round_trip(&record, &expected);
    }

    #[test]
    fn what_no_encoder_writes_is_refused() {
        assert!(deserialize::<bool>(&[2]).is_err());
        assert!(deserialize::<Option<u8>>(&[2, 0]).is_err());
        assert!(deserialize::<String>(&[1, 0, 0, 0, 0, 0, 0, 0, 0xFF]).is_err());
        assert!(deserialize::<char>(&[0xFF]).is_err());
        assert!(deserialize::<char>(&[0xC3]).is_err(), "a char cut short");
        assert!(
            deserialize::<Shape>(&[4, 0, 0, 0]).is_err(),
            "no fifth variant"
        );
        assert!(deserialize::<u64>(&[1, 2, 3]).is_err());
        assert!(deserialize::<Record>(&[]).is_err());
    }

    /// A length is checked against the input before anything is allocated,
    /// so a hostile one costs nothing.
    #[test]
    fn a_length_longer_than_the_input_is_refused_without_allocating_it() {
        let huge = u64::MAX.to_le_bytes();
        assert!(deserialize::<Vec<u8>>(&huge).is_err());
        assert!(deserialize::<String>(&huge).is_err());
        assert!(deserialize::<Vec<Vec<u8>>>(&huge).is_err());
        assert!(deserialize::<BTreeMap<u8, u8>>(&huge).is_err());
        let mut almost = 3u64.to_le_bytes().to_vec();
        almost.extend([1, 2]);
        assert!(deserialize::<Vec<u8>>(&almost).is_err());
    }

    #[test]
    fn trailing_bytes_are_ignored_or_refused_as_asked() {
        let bytes = [5, 0, 0, 0, 9];
        assert_eq!(deserialize::<u32>(&bytes).unwrap(), 5);
        assert_eq!(
            Options::new()
                .allow_trailing_bytes()
                .deserialize::<u32>(&bytes)
                .unwrap(),
            5
        );
        assert!(
            Options::new()
                .reject_trailing_bytes()
                .deserialize::<u32>(&bytes)
                .is_err()
        );
        assert_eq!(
            Options::new()
                .reject_trailing_bytes()
                .deserialize::<u32>(&bytes[..4])
                .unwrap(),
            5
        );
    }

    /// bincode 1.x applied a limit only when encoding (it ignored one when
    /// decoding from memory); this applies it both ways, and a value exactly
    /// at the limit passes.
    #[test]
    fn a_size_limit_holds_when_encoding_and_when_decoding() {
        let value = vec![1u8; 10]; // 18 bytes encoded
        let at = Options::new().with_limit(18);
        let under = Options::new().with_limit(17);
        let bytes = at.serialize(&value).unwrap();
        assert_eq!(bytes.len(), 18);
        assert!(under.serialize(&value).is_err());
        assert_eq!(at.deserialize::<Vec<u8>>(&bytes).unwrap(), value);
        assert!(under.deserialize::<Vec<u8>>(&bytes).is_err());
        // Trailing bytes are not taken, so they do not count.
        let mut longer = bytes.clone();
        longer.extend([0; 100]);
        assert_eq!(at.deserialize::<Vec<u8>>(&longer).unwrap(), value);
    }

    /// The format does not say what it holds, so a type that must look
    /// before it reads is refused rather than misread; so is a sequence that
    /// cannot say its length first.
    #[test]
    fn what_the_format_cannot_express_is_an_error() {
        #[derive(Debug, Serialize, Deserialize)]
        #[serde(untagged)]
        enum Either {
            Number(u8),
            Text(String),
        }
        let err = deserialize::<Either>(&[1]).unwrap_err();
        assert!(err.to_string().contains("deserialize_any"), "{err}");

        struct Unsized;
        impl Serialize for Unsized {
            fn serialize<S: ser::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.collect_seq((0..3u8).filter(|n| n % 2 == 0))
            }
        }
        assert!(serialize(&Unsized).is_err());
        // With an exact length it is an ordinary sequence.
        let mut out = Serializer { out: Vec::new() };
        (&mut out).collect_seq([4u8, 6]).unwrap();
        assert_eq!(out.out, [2, 0, 0, 0, 0, 0, 0, 0, 4, 6]);
    }

    /// Borrowed strings and bytes point into the input instead of copying.
    #[test]
    fn strings_and_bytes_can_borrow_from_the_input() {
        #[derive(Deserialize)]
        struct View<'a> {
            name: &'a str,
            #[serde(borrow, with = "borrowed_bytes")]
            data: &'a [u8],
        }
        mod borrowed_bytes {
            pub fn deserialize<'de, D: serde::Deserializer<'de>>(
                d: D,
            ) -> Result<&'de [u8], D::Error> {
                serde::Deserialize::deserialize(d)
            }
        }
        let bytes = [1, 0, 0, 0, 0, 0, 0, 0, b'k', 2, 0, 0, 0, 0, 0, 0, 0, 5, 6];
        let view: View = deserialize(&bytes).unwrap();
        assert_eq!(view.name, "k");
        assert_eq!(view.data, [5, 6]);
        assert!(std::ptr::eq(view.name.as_ptr(), &bytes[8]));
    }
}
