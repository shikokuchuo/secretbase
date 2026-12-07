# secretbase - Encoding and Decoding Functions ---------------------------------

#' Base64 Encoding
#'
#' Encodes an object to base64.
#'
#' Character strings and raw vectors without attributes are encoded directly.
#' Other objects use R serialization version 3 (big-endian).
#'
#' @param x an object.
#' @param convert logical `TRUE` for a character string or `FALSE` for a raw
#'   vector.
#' @param url logical `TRUE` for unpadded base64url (RFC 4648 section 5), which
#'   uses `-` and `_` instead of `+` and `/`, or `FALSE` for standard base64.
#'
#' @return A character string or raw vector, as set by `convert`.
#'
#' @references
#' Based on Mbed TLS by 'The Mbed TLS Contributors':
#' <https://www.trustedfirmware.org/projects/mbed-tls>.
#'
#' @seealso [base64dec()]
#'
#' @examples
#' base64enc("secret base")
#' base64enc(as.raw(c(1L, 2L, 4L)), convert = FALSE)
#' base64enc(data.frame())
#' base64enc("secret base", url = TRUE)
#'
#' @export
#'
base64enc <- function(x, convert = TRUE, url = FALSE) {
  .Call(secretbase_base64enc, x, convert, url)
}

#' Base64 Decoding
#'
#' Decodes an object from base64.
#'
#' Use the `convert` value that reverses the original encoding. The `url` value
#' must also match. Base64url input must use `-` and `_` without padding; `+`,
#' `/` and `=` are rejected.
#'
#' @param x an object.
#' @param convert logical `TRUE` for a character string, `FALSE` for a raw vector,
#'   or `NA` to unserialize the decoded object.
#' @inheritParams base64enc
#'
#' @return A character string, raw vector or other object, as set by `convert`.
#'
#' @references
#' Based on Mbed TLS by 'The Mbed TLS Contributors':
#' <https://www.trustedfirmware.org/projects/mbed-tls>.
#'
#' @seealso [base64enc()]
#'
#' @examples
#' base64dec(base64enc("secret base"))
#' base64dec(base64enc(as.raw(c(1L, 2L, 4L))), convert = FALSE)
#' base64dec(base64enc(data.frame()), convert = NA)
#' base64dec(base64enc("secret base", url = TRUE), url = TRUE)
#'
#' @export
#'
base64dec <- function(x, convert = TRUE, url = FALSE) {
  .Call(secretbase_base64dec, x, convert, url)
}

#' Base58 Encoding
#'
#' Encodes an object to base58 with a 4-byte double-SHA-256 checksum and no
#' version byte.
#'
#' Character strings and raw vectors without attributes are encoded directly.
#' Other objects use R serialization version 3 (big-endian).
#'
#' @param x an object.
#' @param convert logical `TRUE` for a character string or `FALSE` for a raw
#'   vector.
#'
#' @return A character string or raw vector, as set by `convert`.
#'
#' @references
#' Based on 'libbase58' by Luke Dashjr:
#' <https://github.com/luke-jr/libbase58>.
#'
#' @seealso [base58dec()]
#'
#' @examples
#' base58enc("secret base")
#' base58enc(as.raw(c(1L, 2L, 4L)), convert = FALSE)
#' base58enc(data.frame())
#'
#' @export
#'
base58enc <- function(x, convert = TRUE) .Call(secretbase_base58enc, x, convert)

#' Base58 Decoding
#'
#' Decodes base58 data and validates its 4-byte double-SHA-256 checksum. No
#' version byte is expected.
#'
#' Use the `convert` value that reverses the original encoding.
#'
#' @param x a character string or raw vector containing base58 data.
#' @param convert logical `TRUE` for a character string, `FALSE` for a raw vector,
#'   or `NA` to unserialize the decoded object.
#'
#' @return A character string, raw vector or other object, as set by `convert`.
#'
#' @references
#' Based on 'libbase58' by Luke Dashjr:
#' <https://github.com/luke-jr/libbase58>.
#'
#' @seealso [base58enc()]
#'
#' @examples
#' base58dec(base58enc("secret base"))
#' base58dec(base58enc(as.raw(c(1L, 2L, 4L))), convert = FALSE)
#' base58dec(base58enc(data.frame()), convert = NA)
#'
#' @export
#'
base58dec <- function(x, convert = TRUE) .Call(secretbase_base58dec, x, convert)

#' CBOR Encoding
#'
#' Encodes an R object to Concise Binary Object Representation (CBOR, RFC 8949).
#'
#' @param x a `NULL`, logical, integer, double, character or raw vector, or list.
#'
#' @return A raw vector containing CBOR data.
#'
#' @details Named lists encode as maps and unnamed lists as arrays. Length-one
#' vectors encode as scalars and longer vectors as arrays. `NA` encodes as
#' undefined. Atomic vector names are ignored.
#'
#' CBOR arrays decode as lists, so atomic vectors do not round-trip.
#'
#' @seealso [cbordec()]
#'
#' @examples
#' cborenc(list(a = 1L, b = "hello"))
#' cbordec(cborenc(list(x = TRUE, y = as.raw(1:3))))
#'
#' @export
#'
cborenc <- function(x) .Call(secretbase_cborenc, x)

#' CBOR Decoding
#'
#' Decodes Concise Binary Object Representation (CBOR, RFC 8949) data.
#'
#' @param x a raw vector containing CBOR data.
#'
#' @return The decoded R object.
#'
#' @details CBOR types map to R types as follows:
#' \itemize{
#'   \item Integers: integer if in range, otherwise double
#'   \item Floats: double
#'   \item Byte strings: raw
#'   \item Text strings: character
#'   \item false/true: logical
#'   \item null: `NULL`
#'   \item undefined: `NA`
#'   \item Arrays: unnamed lists
#'   \item Maps: named lists, with text string keys
#' }
#'
#' Arrays always decode as lists, including encoded atomic vectors.
#'
#' @seealso [cborenc()]
#'
#' @examples
#' original <- list(a = 1L, b = "test", c = TRUE)
#' cbordec(cborenc(original))
#'
#' @export
cbordec <- function(x) .Call(secretbase_cbordec, x)

#' JSON Encoding
#'
#' Converts an R object to a JSON string for HTTP API request bodies.
#'
#' @section Type mappings:
#' \itemize{
#'   \item Named list: object `{}`
#'   \item Unnamed list or vector: array `[]`
#'   \item Scalar: primitive value
#'   \item Character: string, with escaping
#'   \item Numeric or integer: number
#'   \item Logical: `true` or `false`
#'   \item `NULL`, `NA` or unsupported type: `null`
#' }
#'
#' @param x an R object.
#'
#' @return A JSON character string.
#'
#' @seealso [jsondec()]
#'
#' @examples
#' jsonenc(list(name = "John", age = 30L))
#' jsonenc(list(valid = TRUE, count = NULL))
#' jsonenc(list(nested = list(a = 1, b = list(2, 3))))
#' jsonenc(list(nums = 1:3, strs = c("a", "b")))
#'
#' @export
jsonenc <- function(x) .Call(secretbase_jsonenc, x)

#' JSON Decoding
#'
#' Converts JSON data to R objects for HTTP API responses.
#'
#' @section Type mappings:
#' \itemize{
#'   \item Object `{}`: named list
#'   \item Array `[]`: unnamed list
#'   \item String: character
#'   \item Number: double
#'   \item `true` or `false`: logical
#'   \item `null`: `NULL`
#' }
#'
#' @section RFC 8259 non-conformance:
#' \itemize{
#'   \item Invalid JSON returns an empty list, so a top-level empty array is
#'     indistinguishable from a failed decode.
#'   \item NUL escapes (`\\u0000`) are unsupported because R strings cannot
#'     contain NUL.
#'   \item Duplicate keys are preserved.
#'   \item Some non-standard numbers are accepted. Invalid escapes are output
#'     literally, and incomplete Unicode escapes are tolerated.
#'   \item Nesting is limited to 512 levels; deeper input raises an error.
#' }
#'
#' @param x a character string or raw vector containing JSON data.
#'
#' @return The decoded R object, or an empty list for invalid input.
#'
#' @seealso [jsonenc()]
#'
#' @examples
#' jsondec('{"name": "John", "age": 30}')
#' jsondec('[1, 2, 3]')
#' jsondec('"a string"')
#' jsondec('123')
#' jsondec('true')
#'
#' @export
jsondec <- function(x) .Call(secretbase_jsondec, x)

#' YAML Encoding
#'
#' Converts an R object to the YAML subset decoded by [yamldec()]. Strings and
#' mapping keys are always double-quoted.
#'
#' @section Type mappings:
#' \itemize{
#'   \item Named list: block mapping
#'   \item Unnamed list or vector: block sequence
#'   \item Scalar: primitive value
#'   \item Character: double-quoted string, with escaping
#'   \item Numeric or integer: number
#'   \item Logical: `true` or `false`
#'   \item `NULL`, `NA` or unsupported type: `null`
#'   \item `Inf`, `-Inf`, `NaN`: `.inf`, `-.inf`, `.nan`
#' }
#'
#' @param x an R object.
#'
#' @return A YAML character string.
#'
#' @seealso [yamldec()]
#'
#' @examples
#' yamlenc(list(name = "example", active = TRUE))
#' yamlenc(list(items = list(list(id = 1L), list(id = 2L))))
#'
#' @export
yamlenc <- function(x) .Call(secretbase_yamlenc, x)

#' YAML Decoding
#'
#' Converts YAML block mappings, sequences and scalars to R objects.
#'
#' @section Type mappings:
#' \itemize{
#'   \item Mapping: named list
#'   \item Sequence: unnamed list
#'   \item String: character
#'   \item Number: double
#'   \item `true` or `false`: logical
#'   \item `null`, `~` or an empty document: `NULL`
#' }
#'
#' @section Supported syntax:
#' Plain, quoted and block scalars, including multi-line plain and quoted forms,
#' YAML 1.2 core-schema values, comments, blank lines, flow collections, compact
#' collections, and one document with optional `---` and `...` markers. A
#' `%YAML 1.2` directive is supported when followed by `---`.
#'
#' @section YAML non-conformance:
#' \itemize{
#'   \item Invalid or unsupported YAML returns an empty list, so a top-level empty
#'     sequence is indistinguishable from a failed decode.
#'   \item NUL escapes (`\\0`, `\\x00`, `\\u0000` and `\\U00000000`) are unsupported
#'     because R strings cannot contain NUL.
#'   \item Anchors, aliases, tags, other directives, complex keys and multiple
#'     documents are unsupported.
#'   \item Mapping keys must be strings. Duplicate keys are preserved.
#'   \item Nesting is limited to 512 levels; deeper input raises an error.
#' }
#'
#' @param x a character string or raw vector containing YAML data.
#'
#' @return The decoded R object, or an empty list for invalid input.
#'
#' @seealso [yamlenc()]
#'
#' @examples
#' yamldec("name: example\nactive: true")
#' yamldec("items:\n  - id: 1\n  - id: 2")
#' yamldec(yamlenc(list(name = "example", values = 1:3)))
#'
#' @export
yamldec <- function(x) .Call(secretbase_yamldec, x)
