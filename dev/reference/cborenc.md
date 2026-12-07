# CBOR Encoding

Encodes an R object to Concise Binary Object Representation (CBOR, RFC
8949).

## Usage

``` r
cborenc(x)
```

## Arguments

- x:

  a `NULL`, logical, integer, double, character or raw vector, or list.

## Value

A raw vector containing CBOR data.

## Details

Named lists encode as maps and unnamed lists as arrays. Length-one
vectors encode as scalars and longer vectors as arrays. `NA` encodes as
undefined. Atomic vector names are ignored.

CBOR arrays decode as lists, so atomic vectors do not round-trip.

## See also

[`cbordec()`](https://shikokuchuo.net/secretbase/dev/reference/cbordec.md)

## Examples

``` r
cborenc(list(a = 1L, b = "hello"))
#>  [1] a2 61 61 01 61 62 65 68 65 6c 6c 6f
cbordec(cborenc(list(x = TRUE, y = as.raw(1:3))))
#> $x
#> [1] TRUE
#> 
#> $y
#> [1] 01 02 03
#> 
```
