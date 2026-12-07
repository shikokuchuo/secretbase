# JSON Encoding

Converts an R object to a JSON string for HTTP API request bodies.

## Usage

``` r
jsonenc(x)
```

## Arguments

- x:

  an R object.

## Value

A JSON character string.

## Type mappings

- Named list: object [`{}`](https://rdrr.io/r/base/Paren.html)

- Unnamed list or vector: array `[]`

- Scalar: primitive value

- Character: string, with escaping

- Numeric or integer: number

- Logical: `true` or `false`

- `NULL`, `NA` or unsupported type: `null`

## See also

[`jsondec()`](https://shikokuchuo.net/secretbase/dev/reference/jsondec.md)

## Examples

``` r
jsonenc(list(name = "John", age = 30L))
#> [1] "{\"name\":\"John\",\"age\":30}"
jsonenc(list(valid = TRUE, count = NULL))
#> [1] "{\"valid\":true,\"count\":null}"
jsonenc(list(nested = list(a = 1, b = list(2, 3))))
#> [1] "{\"nested\":{\"a\":1,\"b\":[2,3]}}"
jsonenc(list(nums = 1:3, strs = c("a", "b")))
#> [1] "{\"nums\":[1,2,3],\"strs\":[\"a\",\"b\"]}"
```
