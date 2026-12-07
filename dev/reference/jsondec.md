# JSON Decoding

Converts JSON data to R objects for HTTP API responses.

## Usage

``` r
jsondec(x)
```

## Arguments

- x:

  a character string or raw vector containing JSON data.

## Value

The decoded R object, or an empty list for invalid input.

## Type mappings

- Object [`{}`](https://rdrr.io/r/base/Paren.html): named list

- Array `[]`: unnamed list

- String: character

- Number: double

- `true` or `false`: logical

- `null`: `NULL`

## RFC 8259 non-conformance

- Invalid JSON returns an empty list, so a top-level empty array is
  indistinguishable from a failed decode.

- NUL escapes (`\\u0000`) are unsupported because R strings cannot
  contain NUL.

- Duplicate keys are preserved.

- Some non-standard numbers are accepted. Invalid escapes are output
  literally, and incomplete Unicode escapes are tolerated.

- Nesting is limited to 512 levels; deeper input raises an error.

## See also

[`jsonenc()`](https://shikokuchuo.net/secretbase/dev/reference/jsonenc.md)

## Examples

``` r
jsondec('{"name": "John", "age": 30}')
#> $name
#> [1] "John"
#> 
#> $age
#> [1] 30
#> 
jsondec('[1, 2, 3]')
#> [[1]]
#> [1] 1
#> 
#> [[2]]
#> [1] 2
#> 
#> [[3]]
#> [1] 3
#> 
jsondec('"a string"')
#> [1] "a string"
jsondec('123')
#> [1] 123
jsondec('true')
#> [1] TRUE
```
