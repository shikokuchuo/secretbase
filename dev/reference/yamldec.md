# YAML Decoding

Converts YAML block mappings, sequences and scalars to R objects.

## Usage

``` r
yamldec(x)
```

## Arguments

- x:

  a character string or raw vector containing YAML data.

## Value

The decoded R object, or an empty list for invalid input.

## Type mappings

- Mapping: named list

- Sequence: unnamed list

- String: character

- Number: double

- `true` or `false`: logical

- `null`, `~` or an empty document: `NULL`

## Supported syntax

Plain, quoted and block scalars, including multi-line plain and quoted
forms, YAML 1.2 core-schema values, comments, blank lines, flow
collections, compact collections, and one document with optional `---`
and `...` markers. A `%YAML 1.2` directive is supported when followed by
`---`.

## YAML non-conformance

- Invalid or unsupported YAML returns an empty list, so a top-level
  empty sequence is indistinguishable from a failed decode.

- NUL escapes (`\\0`, `\\x00`, `\\u0000` and `\\U00000000`) are
  unsupported because R strings cannot contain NUL.

- Anchors, aliases, tags, other directives, complex keys and multiple
  documents are unsupported.

- Mapping keys must be strings. Duplicate keys are preserved.

- Nesting is limited to 512 levels; deeper input raises an error.

## See also

[`yamlenc()`](https://shikokuchuo.net/secretbase/dev/reference/yamlenc.md)

## Examples

``` r
yamldec("name: example\nactive: true")
#> $name
#> [1] "example"
#> 
#> $active
#> [1] TRUE
#> 
yamldec("items:\n  - id: 1\n  - id: 2")
#> $items
#> $items[[1]]
#> $items[[1]]$id
#> [1] 1
#> 
#> 
#> $items[[2]]
#> $items[[2]]$id
#> [1] 2
#> 
#> 
#> 
yamldec(yamlenc(list(name = "example", values = 1:3)))
#> $name
#> [1] "example"
#> 
#> $values
#> $values[[1]]
#> [1] 1
#> 
#> $values[[2]]
#> [1] 2
#> 
#> $values[[3]]
#> [1] 3
#> 
#> 
```
