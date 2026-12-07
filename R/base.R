# secretbase - Encoding and Decoding Functions ---------------------------------

#' Base64 Encode
#'
#' Encodes a character string, raw vector or other object to base64 encoding.
#'
#' A character string or raw vector (with no attributes) is encoded as is,
#' whilst all other objects are first serialized (using R serialisation version
#' 3, big-endian representation).
#'
#' Set `url = TRUE` for the URL- and filename-safe variant (RFC 4648 section 5),
#' which substitutes `-` and `_` for `+` and `/` and omits padding (`=`), making
#' the output safe to use within URLs and filenames without further escaping.
#'
#' @param x an object.
#' @param convert logical `TRUE` to encode to a character string or `FALSE` to a
#'   raw vector.
#' @param url logical `TRUE` to use the URL- and filename-safe base64url alphabet
#'   without padding, or `FALSE` (the default) for standard base64.
#'
#' @return A character string or raw vector depending on the value of `convert`.
#'
#' @references
#' This implementation is based that by 'The Mbed TLS Contributors' under the
#' 'Mbed TLS' Trusted Firmware Project at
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

#' Base64 Decode
#'
#' Decodes a character string, raw vector or other object from base64 encoding.
#'
#' The value of `convert` should be set to `TRUE`, `FALSE` or `NA` to be the
#' reverse of the 3 encoding operations (for strings, raw vectors and arbitrary
#' objects), in order to return the original object.
#'
#' Set `url = TRUE` to decode the URL- and filename-safe variant (RFC 4648
#' section 5), which expects the `-` and `_` alphabet without padding; inputs
#' containing `+`, `/` or `=` are then rejected. The value of `url` must match
#' the variant used to encode.
#'
#' @param x an object.
#' @param convert logical `TRUE` to convert back to a character string, `FALSE`
#'   to convert back to a raw vector or `NA` to decode and then unserialize back
#'   to the original object.
#' @inheritParams base64enc
#'
#' @return A character string, raw vector, or other object depending on the
#'   value of `convert`.
#'
#' @references
#' This implementation is based that by 'The Mbed TLS Contributors' under the
#' 'Mbed TLS' Trusted Firmware Project at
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

#' Base58 Encode
#'
#' Encodes a character string, raw vector or other object to base58 encoding
#' with a 4-byte checksum suffix.
#'
#' Adds a 4-byte checksum suffix (double SHA-256) to the data before base58
#' encoding. Note: does not include a version byte prefix (unlike Bitcoin
#' Base58Check).
#'
#' A character string or raw vector (with no attributes) is encoded as is,
#' whilst all other objects are first serialized (using R serialisation version
#' 3, big-endian representation).
#'
#' @param x an object.
#' @param convert logical `TRUE` to encode to a character string or `FALSE` to a
#'   raw vector.
#'
#' @return A character string or raw vector depending on the value of `convert`.
#'
#' @references
#' This implementation is based on 'libbase58' by Luke Dashjr under the MIT
#' licence at <https://github.com/luke-jr/libbase58>.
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

#' Base58 Decode
#'
#' Decodes a character string or raw vector from base58 encoding with checksum.
#'
#' The 4-byte checksum suffix is verified using double SHA-256 and an error is
#' raised if validation fails. Note: does not expect a version byte prefix
#' (unlike Bitcoin Base58Check).
#'
#' The value of `convert` should be set to `TRUE`, `FALSE` or `NA` to be the
#' reverse of the 3 encoding operations (for strings, raw vectors and arbitrary
#' objects), in order to return the original object.
#'
#' @param x a character string or raw vector containing base58 encoded data.
#' @param convert logical `TRUE` to convert back to a character string, `FALSE`
#'   to convert back to a raw vector or `NA` to decode and then unserialize back
#'   to the original object.
#'
#' @return A character string, raw vector, or other object depending on the
#'   value of `convert`.
#'
#' @references
#' This implementation is based on 'libbase58' by Luke Dashjr under the MIT
#' licence at <https://github.com/luke-jr/libbase58>.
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

#' CBOR Encode
#'
#' Encode an R object to CBOR (Concise Binary Object Representation, RFC 8949)
#' format.
#'
#' @param x R object to encode. Supported types: NULL, logical, integer, double,
#'   character, raw vectors, and lists (named lists become CBOR maps, unnamed
#'   become CBOR arrays).
#'
#' @return A raw vector containing the CBOR-encoded data.
#'
#' @details This implementation supports a minimal CBOR subset:
#' \itemize{
#'   \item Unsigned and negative integers
#'   \item Float64
#'   \item Byte strings (raw vectors)
#'   \item Text strings (UTF-8)
#'   \item Simple values: false, true, null, undefined
#'   \item Arrays (unnamed lists/vectors)
#'   \item Maps (named lists)
#' }
#'
#' Scalars (length-1 vectors) encode as CBOR primitives; longer vectors encode
#' as CBOR arrays. NA values encode as CBOR undefined. Names on atomic vectors
#' are ignored.
#'
#' Note: atomic vectors do not round-trip perfectly as CBOR arrays decode to
#' lists. Named lists round-trip correctly as CBOR maps.
#'
#' @seealso [cbordec()]
#'
#' @examples
#' # Encode a named list (becomes CBOR map)
#' cborenc(list(a = 1L, b = "hello"))
#'
#' # Round-trip
#' cbordec(cborenc(list(x = TRUE, y = as.raw(1:3))))
#'
#' @export
#'
cborenc <- function(x) .Call(secretbase_cborenc, x)

#' CBOR Decode
#'
#' Decode CBOR (Concise Binary Object Representation, RFC 8949) data to an R
#' object.
#'
#' @param x A raw vector containing CBOR-encoded data.
#'
#' @return The decoded R object.
#'
#' @details CBOR types map to R types as follows:
#' \itemize{
#'   \item Integers: integer (if within range) or double
#'   \item Float16/Float32/Float64: double
#'   \item Byte strings: raw vectors
#'   \item Text strings: character
#'   \item false/true: logical
#'   \item null: NULL
#'   \item undefined: NA
#'   \item Arrays: lists
#'   \item Maps: named lists (keys must be text strings)
#' }
#'
#' Note: CBOR arrays always decode to lists, so R atomic vectors encoded via
#' [cborenc()] will decode to lists rather than vectors.
#'
#' @seealso [cborenc()]
#'
#' @examples
#' # Round-trip encoding
#' original <- list(a = 1L, b = "test", c = TRUE)
#' cbordec(cborenc(original))
#'
#' @export
cbordec <- function(x) .Call(secretbase_cbordec, x)

#' JSON Encode
#'
#' Minimal JSON encoder. Converts an R object to a JSON string.
#'
#' This is a minimal implementation designed for creating HTTP API request
#' bodies.
#'
#' @section Type Mappings:
#' \itemize{
#'   \item Named list -> object `{}`
#'   \item Unnamed list -> array `[]`
#'   \item Character -> string (with escaping)
#'   \item Numeric/integer -> number
#'   \item Logical -> `true`/`false`
#'   \item `NULL`, `NA` -> `null`
#'   \item Scalars (length 1) -> primitive value
#'   \item Vectors (length > 1) -> array `[]`
#'   \item Unsupported types (e.g., functions) -> `null`
#' }
#'
#' @param x An R object to encode as JSON.
#'
#' @return A character string containing the JSON representation.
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

#' JSON Decode
#'
#' Minimal JSON parser. Converts JSON to R objects with proper type handling.
#'
#' This is a minimal implementation designed for parsing HTTP API responses.
#'
#' @section Type Mappings:
#' \itemize{
#'   \item Object `{}` -> named list
#'   \item Array `[]` -> unnamed list
#'   \item String -> character
#'   \item Number -> numeric
#'   \item `true`/`false` -> logical
#'   \item `null` -> `NULL`
#' }
#'
#' @section RFC 8259 Non-conformance:
#' \itemize{
#'   \item Invalid JSON returns an empty list instead of erroring.
#'   \item Duplicate keys are preserved; R accessors (`$`, `[[`) return first
#'     match.
#'   \item Non-standard number forms may be accepted (e.g., leading zeros,
#'     hexadecimal).
#'   \item Invalid escape sequences are output literally (e.g., `\\uZZZZ`
#'     becomes `"uZZZZ"`).
#'   \item Incomplete Unicode escape sequences for emoji are tolerated.
#'   \item Nesting depth is limited to 512 levels.
#' }
#'
#' @param x Character string or raw vector containing JSON data.
#'
#' @return The corresponding R object, or an empty list for invalid input.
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

#' YAML Encode
#'
#' Minimal YAML encoder. Converts R objects to indentation-based YAML mappings
#' and sequences.
#'
#' This is a minimal implementation which emits only the subset understood by
#' [yamldec()]. Strings and mapping keys are always double-quoted.
#'
#' @section Type Mappings:
#' \itemize{
#'   \item Named list -> block mapping
#'   \item Unnamed list -> block sequence
#'   \item Character -> double-quoted string (with escaping)
#'   \item Numeric/integer -> number
#'   \item Logical -> `true`/`false`
#'   \item `NULL`, `NA` -> `null`
#'   \item `Inf`, `-Inf`, `NaN` -> `.inf`, `-.inf`, `.nan`
#'   \item Scalars (length 1) -> primitive value
#'   \item Vectors (length > 1) -> block sequence
#'   \item Unsupported types (e.g., functions) -> `null`
#' }
#'
#' @param x An R object to encode as YAML.
#'
#' @return A character string containing the YAML representation.
#'
#' @seealso [yamldec()]
#'
#' @examples
#' yamlenc(list(name = "example", active = TRUE))
#' yamlenc(list(items = list(list(id = 1L), list(id = 2L))))
#'
#' @export
yamlenc <- function(x) .Call(secretbase_yamlenc, x)

#' YAML Decode
#'
#' Minimal YAML parser. Converts YAML block mappings, sequences and scalar
#' values to R objects.
#'
#' @section Type Mappings:
#' \itemize{
#'   \item Mapping -> named list
#'   \item Sequence -> unnamed list
#'   \item String -> character
#'   \item Number -> numeric
#'   \item `true`/`false` -> logical
#'   \item `null`/`~` -> `NULL`
#' }
#'
#' @section Supported Syntax:
#' Supports plain, single-quoted and double-quoted scalars, YAML 1.2 core-schema
#' null/boolean/integer/float forms, comments, blank lines, nested single-line
#' flow collections, literal `|` and folded `>` block scalars with indentation
#' and chomping indicators, compact mappings and sequences, and one document
#' with optional `---` and `...` markers.
#'
#' @section YAML Non-conformance:
#' \itemize{
#'   \item This implements a YAML subset, not complete YAML 1.2.
#'   \item Invalid or unsupported YAML returns an empty list instead of
#'     erroring.
#'   \item Multiline flow collections and multiline plain/quoted scalars are
#'     unsupported.
#'   \item Anchors, aliases, tags, directives, complex keys and multiple
#'     documents are unsupported.
#'   \item Mapping keys must be strings; duplicate keys are preserved.
#'   \item Numbers are returned as doubles.
#'   \item Nesting depth is limited to 512 levels.
#' }
#'
#' @param x Character string or raw vector containing YAML data.
#'
#' @return The corresponding R object, or an empty list for invalid input.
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
