# YAML Encoding

Converts an R object to the YAML subset decoded by
[`yamldec()`](https://shikokuchuo.net/secretbase/dev/reference/yamldec.md).
Strings and mapping keys are always double-quoted.

## Usage

``` r
yamlenc(x)
```

## Arguments

- x:

  an R object.

## Value

A YAML character string.

## Type mappings

- Named list: block mapping

- Unnamed list or vector: block sequence

- Scalar: primitive value

- Character: double-quoted string, with escaping

- Numeric or integer: number

- Logical: `true` or `false`

- `NULL`, `NA` or unsupported type: `null`

- `Inf`, `-Inf`, `NaN`: `.inf`, `-.inf`, `.nan`

## See also

[`yamldec()`](https://shikokuchuo.net/secretbase/dev/reference/yamldec.md)

## Examples

``` r
yamlenc(list(name = "example", active = TRUE))
#> [1] "\"name\": \"example\"\n\"active\": true\n"
yamlenc(list(items = list(list(id = 1L), list(id = 2L))))
#> [1] "\"items\":\n  -\n    \"id\": 1\n  -\n    \"id\": 2\n"
```
