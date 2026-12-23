//! JSON decoding that keeps an object an object.

/// Decode each named struct from an object only. The derived decoders also read a struct from an
/// array of its fields in order, which no artifact or request may use. Each struct derives its
/// decoder with `#[serde(remote = "Self")]`, so the derive becomes the inherent function that
/// this implementation calls once it holds an object.
#[macro_export]
macro_rules! object_only {
    ($($name:ident),+ $(,)?) => {$(
        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D: ::serde::Deserializer<'de>>(source: D) -> Result<Self, D::Error> {
                struct Object;
                impl<'de> ::serde::de::Visitor<'de> for Object {
                    type Value = $name;

                    fn expecting(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                        f.write_str("an object")
                    }

                    fn visit_map<A: ::serde::de::MapAccess<'de>>(
                        self,
                        map: A,
                    ) -> Result<$name, A::Error> {
                        $name::deserialize(::serde::de::value::MapAccessDeserializer::new(map))
                    }
                }
                source.deserialize_map(Object)
            }
        }
    )+};
}
