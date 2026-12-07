# base64 rejects invalid arguments and input

    Code
      base64dec(base64enc(data.frame()))
    Condition
      Error in `base64dec()`:
      ! data could not be converted to a character string

---

    Code
      base64enc("", convert = 0)
    Condition
      Error in `base64enc()`:
      ! 'convert' must be a logical value

---

    Code
      base64dec("", convert = 1L)
    Condition
      Error in `base64dec()`:
      ! 'convert' must be a logical value

---

    Code
      base64dec("__")
    Condition
      Error in `base64dec()`:
      ! input is not valid base64

---

    Code
      base64dec(404)
    Condition
      Error in `base64dec()`:
      ! input is not valid base64

---

    Code
      base64dec("c2Vjcm V0IGJhc2U=")
    Condition
      Error in `base64dec()`:
      ! input is not valid base64

---

    Code
      base64dec("c===")
    Condition
      Error in `base64dec()`:
      ! input is not valid base64

---

    Code
      base64dec("c=2=")
    Condition
      Error in `base64dec()`:
      ! input is not valid base64

# base64url rejects invalid arguments and input

    Code
      base64dec("", url = "x")
    Condition
      Error in `base64dec()`:
      ! 'url' must be a logical value

---

    Code
      base64dec("+/8", url = TRUE)
    Condition
      Error in `base64dec()`:
      ! input is not valid base64url

---

    Code
      base64dec("-_8=", url = TRUE)
    Condition
      Error in `base64dec()`:
      ! input is not valid base64url

---

    Code
      base64dec("c2VjcmV0a", url = TRUE)
    Condition
      Error in `base64dec()`:
      ! input is not valid base64url

# Base58Check rejects invalid arguments and input

    Code
      base58enc("test", convert = 0)
    Condition
      Error in `base58enc()`:
      ! 'convert' must be a logical value

---

    Code
      base58dec("invalid")
    Condition
      Error in `base58dec()`:
      ! input is not valid base58

---

    Code
      base58dec("")
    Condition
      Error in `base58dec()`:
      ! base58 checksum validation failed

---

    Code
      base58dec("111")
    Condition
      Error in `base58dec()`:
      ! base58 checksum validation failed

---

    Code
      base58dec("1111")
    Condition
      Error in `base58dec()`:
      ! base58 checksum validation failed

---

    Code
      base58dec(404)
    Condition
      Error in `base58dec()`:
      ! input is not valid base58

---

    Code
      base58dec(base58enc("test"), convert = 1L)
    Condition
      Error in `base58dec()`:
      ! 'convert' must be a logical value

---

    Code
      base58dec("\x80")
    Condition
      Error in `base58dec()`:
      ! input is not valid base58

# CBOR rejects unsupported and truncated input

    Code
      cborenc(function() { })
    Condition
      Error in `cborenc()`:
      ! unsupported type for CBOR encoding: closure

---

    Code
      cbordec(raw(0))
    Condition
      Error in `cbordec()`:
      ! CBOR decode error: unexpected end of input

---

    Code
      cbordec("test")
    Condition
      Error in `cbordec()`:
      ! 'x' must be a raw vector

---

    Code
      cbordec(as.raw(c(25, 1)))
    Condition
      Error in `cbordec()`:
      ! CBOR decode error: unexpected end of input

---

    Code
      cbordec(as.raw(c(26, 1, 2)))
    Condition
      Error in `cbordec()`:
      ! CBOR decode error: unexpected end of input

---

    Code
      cbordec(as.raw(c(27, 1)))
    Condition
      Error in `cbordec()`:
      ! CBOR decode error: unexpected end of input

---

    Code
      cbordec(as.raw(28))
    Condition
      Error in `cbordec()`:
      ! CBOR decode error: invalid additional info 28

---

    Code
      cbordec(as.raw(192))
    Condition
      Error in `cbordec()`:
      ! CBOR decode error: unsupported major type 6

---

    Code
      cbordec(as.raw(224))
    Condition
      Error in `cbordec()`:
      ! CBOR decode error: unsupported simple value 0xe0

---

    Code
      cbordec(as.raw(c(161, 1, 1)))
    Condition
      Error in `cbordec()`:
      ! CBOR decode error: map key must be text string

---

    Code
      cbordec(as.raw(c(66, 1)))
    Condition
      Error in `cbordec()`:
      ! CBOR decode error: byte string exceeds input

---

    Code
      cbordec(as.raw(c(98, 97)))
    Condition
      Error in `cbordec()`:
      ! CBOR decode error: text string exceeds input

---

    Code
      cbordec(as.raw(c(251, 1)))
    Condition
      Error in `cbordec()`:
      ! CBOR decode error: float64 exceeds input

---

    Code
      cbordec(as.raw(c(250, 1)))
    Condition
      Error in `cbordec()`:
      ! CBOR decode error: float32 exceeds input

---

    Code
      cbordec(as.raw(c(249, 1)))
    Condition
      Error in `cbordec()`:
      ! CBOR decode error: float16 exceeds input

---

    Code
      cbordec(as.raw(c(161, 98, 97)))
    Condition
      Error in `cbordec()`:
      ! CBOR decode error: map key exceeds input

---

    Code
      cbordec(as.raw(c(rep(129, 513), 0)))
    Condition
      Error in `cbordec()`:
      ! CBOR decode error: nesting depth exceeded

# JSON enforces its nesting limit

    Code
      jsondec(make_nested(513))
    Condition
      Error in `jsondec()`:
      ! JSON nesting too deep (maximum depth: 512)

# YAML validates UTF-8 input

    Code
      yamlenc(invalid_utf8_string)
    Condition
      Error in `yamlenc()`:
      ! YAML strings must be valid UTF-8

# YAML enforces nesting limits

    Code
      yamldec(make_nested_yaml(513))
    Condition
      Error in `yamldec()`:
      ! YAML nesting too deep (maximum depth: 512)

---

    Code
      yamldec(make_nested_flow(513))
    Condition
      Error in `yamldec()`:
      ! YAML nesting too deep (maximum depth: 512)

---

    Code
      yamldec(make_nested_multiline_flow(513))
    Condition
      Error in `yamldec()`:
      ! YAML nesting too deep (maximum depth: 512)

---

    Code
      yamlenc(deep_yaml)
    Condition
      Error in `yamlenc()`:
      ! YAML nesting too deep (maximum depth: 512)

