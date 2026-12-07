# SHA-3 Cryptographic Hash Algorithms

Returns a SHA-3 hash of an object or file.

## Usage

``` r
sha3(x, bits = 256L, convert = TRUE, file)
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

NIST SHA-3 standard:
[doi:10.6028/NIST.FIPS.202](https://doi.org/10.6028/NIST.FIPS.202) .

Based on Mbed TLS by 'The Mbed TLS Contributors':
<https://www.trustedfirmware.org/projects/mbed-tls>.

## Examples

``` r
sha3("secret base")
#> [1] "a721d57570e7ce366adee2fccbe9770723c6e3622549c31c7cab9dbb4a795520"
sha3("secret base", convert = FALSE)
#>  [1] a7 21 d5 75 70 e7 ce 36 6a de e2 fc cb e9 77 07 23 c6 e3 62 25 49 c3 1c 7c
#> [26] ab 9d bb 4a 79 55 20
sha3("secret base", bits = 224)
#> [1] "5511b3469d3f1a87b62ce8f0d2dc9510ec5e4547579b8afb32052f99"
sha3("secret base", bits = 384)
#> [1] "79e54f865df004dde10dc2f61baf47eb4637c68d87a2baeb7fe6bc0ac983c2154835ec7deb49b16c246c0dc1d43e32f9"
sha3("secret base", bits = 512)
#> [1] "31076b4690961320a761be0951eeaa9efd0c75c37137a2a50877cbebb8afcc6d7927c41a120ae8fa73fdce8fff726fcbc51d448d020240bc7455963a16e639b1"

file <- tempfile()
cat("secret base", file = file)
sha3(file = file)
#> [1] "a721d57570e7ce366adee2fccbe9770723c6e3622549c31c7cab9dbb4a795520"
unlink(file)
```
