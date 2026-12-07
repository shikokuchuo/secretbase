# Base58 Encoding

Encodes an object to base58 with a 4-byte double-SHA-256 checksum and no
version byte.

## Usage

``` r
base58enc(x, convert = TRUE)
```

## Arguments

- x:

  an object.

- convert:

  logical `TRUE` for a character string or `FALSE` for a raw vector.

## Value

A character string or raw vector, as set by `convert`.

## Details

Character strings and raw vectors without attributes are encoded
directly. Other objects use R serialization version 3 (big-endian).

## References

Based on 'libbase58' by Luke Dashjr:
<https://github.com/luke-jr/libbase58>.

## See also

[`base58dec()`](https://shikokuchuo.net/secretbase/dev/reference/base58dec.md)

## Examples

``` r
base58enc("secret base")
#> [1] "4EFRHUcj9ookBnv1yX9Gt"
base58enc(as.raw(c(1L, 2L, 4L)), convert = FALSE)
#> [1] 33 44 56 41 66 71 55 64 77
base58enc(data.frame())
#> [1] "Z8bXTedt3w8U2RnVmN2CwQTBjJc27kcDbM4yYidsG3bSe6VYmeUiKKPg2mHStvqTdustGg5RHFrhFSvmcsDBG21oKmVtFgav4oJRPHoahpmNRYMHqocDmoXtqbqtHQPzwBQC42cXYa7hc1iFw6jrg9yNVP7fj567rZauJhonehJtZbHuLRs2wG11qcMrW4GXmnKYic8VJR"
```
