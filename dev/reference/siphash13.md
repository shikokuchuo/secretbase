# SipHash Pseudorandom Function

Returns a fast SipHash-1-3 keyed hash of an object or file. SipHash is a
pseudorandom function, not a cryptographic hash algorithm.

## Usage

``` r
siphash13(x, key = NULL, convert = TRUE, file)
```

## Arguments

- x:

  object to hash. Character strings and raw vectors without attributes
  are hashed directly. Other objects are stream-hashed using R
  serialization.

- key:

  optional 16-byte (128-bit) key as a character string or raw vector.
  Longer keys are truncated and shorter keys padded with trailing zeros.
  `NULL` is equivalent to `0`. Only the first element of a character
  vector is used.

- convert:

  logical `TRUE` for a hex string, `FALSE` for a raw vector, or `NA` for
  an integer vector.

- file:

  character file path. If supplied, `x` is ignored. Files are
  stream-hashed and can be larger than memory.

## Value

A character string, raw vector or integer vector, as set by `convert`.

## Serialization

Objects use R serialization version 3 (big-endian), without the version
and encoding headers, for portability across platforms. Serialization
streams directly into the hash without allocating the serialized object.

## References

Aumasson and Bernstein, 'SipHash: a fast short-input PRF' (2012):
<https://ia.cr/2012/351>.

Based on c-siphash by Daniele Nicolodi, David Rheinsberg and Tom
Gundersen: <https://github.com/c-util/c-siphash>, and the reference
implementation by Jean-Philippe Aumasson and Daniel J. Bernstein:
<https://github.com/veorq/SipHash>.

## Examples

``` r
siphash13("secret base")
#> [1] "48c60a316babef0e"
siphash13("secret base", convert = FALSE)
#> [1] 48 c6 0a 31 6b ab ef 0e
siphash13("secret", key = "base")
#> [1] "a790b03148f72cce"
siphash13("secret", key = charToRaw("base"))
#> [1] "a790b03148f72cce"

file <- tempfile()
cat("secret base", file = file)
siphash13(file = file)
#> [1] "48c60a316babef0e"
unlink(file)
```
