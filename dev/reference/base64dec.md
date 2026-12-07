# Base64 Decoding

Decodes an object from base64.

## Usage

``` r
base64dec(x, convert = TRUE, url = FALSE)
```

## Arguments

- x:

  an object.

- convert:

  logical `TRUE` for a character string, `FALSE` for a raw vector, or
  `NA` to unserialize the decoded object.

- url:

  logical `TRUE` for unpadded base64url (RFC 4648 section 5), which uses
  `-` and `_` instead of `+` and `/`, or `FALSE` for standard base64.

## Value

A character string, raw vector or other object, as set by `convert`.

## Details

Use the `convert` value that reverses the original encoding. The `url`
value must also match. Base64url input must use `-` and `_` without
padding; `+`, `/` and `=` are rejected.

## References

Based on Mbed TLS by 'The Mbed TLS Contributors':
<https://www.trustedfirmware.org/projects/mbed-tls>.

## See also

[`base64enc()`](https://shikokuchuo.net/secretbase/dev/reference/base64enc.md)

## Examples

``` r
base64dec(base64enc("secret base"))
#> [1] "secret base"
base64dec(base64enc(as.raw(c(1L, 2L, 4L))), convert = FALSE)
#> [1] 01 02 04
base64dec(base64enc(data.frame()), convert = NA)
#> data frame with 0 columns and 0 rows
base64dec(base64enc("secret base", url = TRUE), url = TRUE)
#> [1] "secret base"
```
