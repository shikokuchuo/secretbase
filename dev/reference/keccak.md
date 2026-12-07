# Keccak Cryptographic Hash Algorithms

Returns a Keccak hash of an object or file.

## Usage

``` r
keccak(x, bits = 256L, convert = TRUE, file)
```

## Arguments

- x:

  object to hash. Character strings and raw vectors without attributes
  are hashed directly. Other objects are stream-hashed using R
  serialization.

- bits:

  integer output size: `224`, `256`, `384` or `512`.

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

Keccak differs from SHA-3 only in its padding. It was designed by G.
Bertoni, J. Daemen, M. Peeters and G. Van Assche.

Based on Mbed TLS by 'The Mbed TLS Contributors':
<https://www.trustedfirmware.org/projects/mbed-tls>.

## Examples

``` r
keccak("secret base")
#> [1] "3fc6092bbec5a434a9933b486a89fa466c1ca013d1e37ab4348ce3764f3463d1"
keccak("secret base", convert = FALSE)
#>  [1] 3f c6 09 2b be c5 a4 34 a9 93 3b 48 6a 89 fa 46 6c 1c a0 13 d1 e3 7a b4 34
#> [26] 8c e3 76 4f 34 63 d1
keccak("secret base", bits = 224)
#> [1] "1ddaa7776f138ff5bba898ca7530410a52d09da412c4276bda0682a8"
keccak("secret base", bits = 384)
#> [1] "c82bae24175676028e44aa08b9e2424311847adb0b071c68c7ea47edf049b0e935ddd2fc7c499333bccc08c7eb7b1203"
keccak("secret base", bits = 512)
#> [1] "38297e891d9118e4cf6ff5ba6d6de8c2c3bfa790b425848da7b1d8dffcb4a6a3ca2e32ca0a66f36ce2882786ce2299642de8ffd3bae3b51a1ee145fad555a9d8"

file <- tempfile()
cat("secret base", file = file)
keccak(file = file)
#> [1] "3fc6092bbec5a434a9933b486a89fa466c1ca013d1e37ab4348ce3764f3463d1"
unlink(file)
```
