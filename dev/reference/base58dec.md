# Base58 Decoding

Decodes base58 data and validates its 4-byte double-SHA-256 checksum. No
version byte is expected.

## Usage

``` r
base58dec(x, convert = TRUE)
```

## Arguments

- x:

  a character string or raw vector containing base58 data.

- convert:

  logical `TRUE` for a character string, `FALSE` for a raw vector, or
  `NA` to unserialize the decoded object.

## Value

A character string, raw vector or other object, as set by `convert`.

## Details

Use the `convert` value that reverses the original encoding.

## References

Based on 'libbase58' by Luke Dashjr:
<https://github.com/luke-jr/libbase58>.

## See also

[`base58enc()`](https://shikokuchuo.net/secretbase/dev/reference/base58enc.md)

## Examples

``` r
base58dec(base58enc("secret base"))
#> [1] "secret base"
base58dec(base58enc(as.raw(c(1L, 2L, 4L))), convert = FALSE)
#> [1] 01 02 04
base58dec(base58enc(data.frame()), convert = NA)
#> data frame with 0 columns and 0 rows
```
