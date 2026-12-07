# Base64 Encoding

Encodes an object to base64.

## Usage

``` r
base64enc(x, convert = TRUE, url = FALSE)
```

## Arguments

- x:

  an object.

- convert:

  logical `TRUE` for a character string or `FALSE` for a raw vector.

- url:

  logical `TRUE` for unpadded base64url (RFC 4648 section 5), which uses
  `-` and `_` instead of `+` and `/`, or `FALSE` for standard base64.

## Value

A character string or raw vector, as set by `convert`.

## Details

Character strings and raw vectors without attributes are encoded
directly. Other objects use R serialization version 3 (big-endian).

## References

Based on Mbed TLS by 'The Mbed TLS Contributors':
<https://www.trustedfirmware.org/projects/mbed-tls>.

## See also

[`base64dec()`](https://shikokuchuo.net/secretbase/dev/reference/base64dec.md)

## Examples

``` r
base64enc("secret base")
#> [1] "c2VjcmV0IGJhc2U="
base64enc(as.raw(c(1L, 2L, 4L)), convert = FALSE)
#> [1] 41 51 49 45
base64enc(data.frame())
#> [1] "WAoAAAADAAQGAgADBQAAAAAFVVRGLTgAAAMTAAAAAAAABAIAAAABAAQACQAAAAVuYW1lcwAAABAAAAAAAAAEAgAAAAEABAAJAAAACXJvdy5uYW1lcwAAAA0AAAAAAAAEAgAAAAEABAAJAAAABWNsYXNzAAAAEAAAAAEABAAJAAAACmRhdGEuZnJhbWUAAAD+"
base64enc("secret base", url = TRUE)
#> [1] "c2VjcmV0IGJhc2U"
```
