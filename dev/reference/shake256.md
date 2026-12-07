# SHAKE256 Extendable Output Function

Returns a SHAKE256 hash of an object or file.

## Usage

``` r
shake256(x, bits = 256L, convert = TRUE, file)
```

## Arguments

- x:

  object to hash. Character strings and raw vectors without attributes
  are hashed directly. Other objects are stream-hashed using R
  serialization.

- bits:

  integer output size, from `8` to `2^24`.

- convert:

  logical `TRUE` for a hex string, `FALSE` for a raw vector, or `NA` for
  an integer vector.

- file:

  character file path. If supplied, `x` is ignored. Files are
  stream-hashed and can be larger than memory.

## Value

A character string, raw vector or integer vector, as set by `convert`.

## Details

Use `bits = 32L` and `convert = NA` to produce an integer random seed.

## Serialization

Objects use R serialization version 3 (big-endian), without the version
and encoding headers, for portability across platforms. Serialization
streams directly into the hash without allocating the serialized object.

## References

Based on Mbed TLS by 'The Mbed TLS Contributors':
<https://www.trustedfirmware.org/projects/mbed-tls>.

## Examples

``` r
shake256("secret base")
#> [1] "995ebac18dbfeb170606cbbc0f2accce85db4db0dcf4fbe4d3efaf8ccf4e0a94"
shake256("secret base", convert = FALSE)
#>  [1] 99 5e ba c1 8d bf eb 17 06 06 cb bc 0f 2a cc ce 85 db 4d b0 dc f4 fb e4 d3
#> [26] ef af 8c cf 4e 0a 94
shake256("secret base", bits = 32L, convert = NA)
#> [1] -1044750695

file <- tempfile()
cat("secret base", file = file)
shake256(file = file)
#> [1] "995ebac18dbfeb170606cbbc0f2accce85db4db0dcf4fbe4d3efaf8ccf4e0a94"
unlink(file)
```
