# CBOR Decoding

Decodes Concise Binary Object Representation (CBOR, RFC 8949) data.

## Usage

``` r
cbordec(x)
```

## Arguments

- x:

  a raw vector containing CBOR data.

## Value

The decoded R object.

## Details

CBOR types map to R types as follows:

- Integers: integer if in range, otherwise double

- Floats: double

- Byte strings: raw

- Text strings: character

- false/true: logical

- null: `NULL`

- undefined: `NA`

- Arrays: unnamed lists

- Maps: named lists, with text string keys

Arrays always decode as lists, including encoded atomic vectors.

## See also

[`cborenc()`](https://shikokuchuo.net/secretbase/dev/reference/cborenc.md)

## Examples

``` r
original <- list(a = 1L, b = "test", c = TRUE)
cbordec(cborenc(original))
#> $a
#> [1] 1
#> 
#> $b
#> [1] "test"
#> 
#> $c
#> [1] TRUE
#> 
```
