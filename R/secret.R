# secretbase - Crypto Functions ------------------------------------------------

#' SHA-3 Cryptographic Hash Algorithms
#'
#' Returns a SHA-3 hash of an object or file.
#'
#' @param x object to hash. Character strings and raw vectors without attributes
#'   are hashed directly. Other objects are stream-hashed using R serialization.
#' @param bits integer output size: `224`, `256`, `384` or `512`.
#' @param convert logical `TRUE` for a hex string, `FALSE` for a raw vector, or
#'   `NA` for an integer vector.
#' @param file character file path. If supplied, `x` is ignored. Files are
#'   stream-hashed and can be larger than memory.
#'
#' @return A character string, raw vector or integer vector, as set by `convert`.
#'
#' @section Serialization:
#' Objects use R serialization version 3 (big-endian), without the version and
#' encoding headers, for portability across platforms. Serialization streams
#' directly into the hash without allocating the serialized object.
#'
#' @references
#' NIST SHA-3 standard: \doi{doi:10.6028/NIST.FIPS.202}.
#'
#' Based on Mbed TLS by 'The Mbed TLS Contributors':
#' <https://www.trustedfirmware.org/projects/mbed-tls>.
#'
#' @examples
#' sha3("secret base")
#' sha3("secret base", convert = FALSE)
#' sha3("secret base", bits = 224)
#' sha3("secret base", bits = 384)
#' sha3("secret base", bits = 512)
#'
#' file <- tempfile()
#' cat("secret base", file = file)
#' sha3(file = file)
#' unlink(file)
#'
#' @export
#'
sha3 <- function(x, bits = 256L, convert = TRUE, file) {
  missing(file) || return(.Call(secretbase_sha3_file, file, bits, convert))
  .Call(secretbase_sha3, x, bits, convert)
}

#' SHAKE256 Extendable Output Function
#'
#' Returns a SHAKE256 hash of an object or file.
#'
#' Use `bits = 32L` and `convert = NA` to produce an integer random seed.
#'
#' @inheritParams sha3
#' @param bits integer output size, from `8` to `2^24`.
#'
#' @return A character string, raw vector or integer vector, as set by `convert`.
#'
#' @inheritSection sha3 Serialization
#'
#' @references
#' Based on Mbed TLS by 'The Mbed TLS Contributors':
#' <https://www.trustedfirmware.org/projects/mbed-tls>.
#'
#' @examples
#' shake256("secret base")
#' shake256("secret base", convert = FALSE)
#' shake256("secret base", bits = 32L, convert = NA)
#'
#' file <- tempfile()
#' cat("secret base", file = file)
#' shake256(file = file)
#' unlink(file)
#'
#' @export
#'
shake256 <- function(x, bits = 256L, convert = TRUE, file) {
  missing(file) || return(.Call(secretbase_shake256_file, file, bits, convert))
  .Call(secretbase_shake256, x, bits, convert)
}

#' Keccak Cryptographic Hash Algorithms
#'
#' Returns a Keccak hash of an object or file.
#'
#' @inheritParams sha3
#'
#' @return A character string, raw vector or integer vector, as set by `convert`.
#'
#' @inheritSection sha3 Serialization
#'
#' @references
#' Keccak differs from SHA-3 only in its padding. It was designed by G. Bertoni,
#' J. Daemen, M. Peeters and G. Van Assche.
#'
#' Based on Mbed TLS by 'The Mbed TLS Contributors':
#' <https://www.trustedfirmware.org/projects/mbed-tls>.
#'
#' @examples
#' keccak("secret base")
#' keccak("secret base", convert = FALSE)
#' keccak("secret base", bits = 224)
#' keccak("secret base", bits = 384)
#' keccak("secret base", bits = 512)
#'
#' file <- tempfile()
#' cat("secret base", file = file)
#' keccak(file = file)
#' unlink(file)
#'
#' @export
#'
keccak <- function(x, bits = 256L, convert = TRUE, file) {
  missing(file) || return(.Call(secretbase_keccak_file, file, bits, convert))
  .Call(secretbase_keccak, x, bits, convert)
}

#' SHA-256 Hash and HMAC
#'
#' Returns a SHA-256 hash of an object or file, or an HMAC if `key` is supplied.
#'
#' @inheritParams sha3
#' @param key optional secret key as a character string or raw vector. Only the
#'   first element of a character vector is used.
#'
#' @return A character string, raw vector or integer vector, as set by `convert`.
#'
#' @inheritSection sha3 Serialization
#'
#' @references
#' NIST SHA-256 standard:
#' <https://csrc.nist.gov/publications/fips/fips180-2/fips180-2.pdf>.
#'
#' Based on Mbed TLS by 'The Mbed TLS Contributors':
#' <https://www.trustedfirmware.org/projects/mbed-tls>.
#'
#' @examples
#' sha256("secret base")
#' sha256("secret base", convert = FALSE)
#' sha256("secret", key = "base")
#' sha256("secret", key = charToRaw("base"))
#'
#' file <- tempfile()
#' cat("secret base", file = file)
#' sha256(file = file)
#' unlink(file)
#'
#' @export
#'
sha256 <- function(x, key = NULL, convert = TRUE, file) {
  missing(file) || return(.Call(secretbase_sha256_file, file, key, convert))
  .Call(secretbase_sha256, x, key, convert)
}

#' SipHash Pseudorandom Function
#'
#' Returns a fast SipHash-1-3 keyed hash of an object or file. SipHash is a
#' pseudorandom function, not a cryptographic hash algorithm.
#'
#' @inheritParams sha3
#' @param key optional 16-byte (128-bit) key as a character string or raw vector.
#'   Longer keys are truncated and shorter keys padded with trailing zeros.
#'   `NULL` is equivalent to `0`. Only the first element of a character vector
#'   is used.
#'
#' @return A character string, raw vector or integer vector, as set by `convert`.
#'
#' @inheritSection sha3 Serialization
#'
#' @references
#' Aumasson and Bernstein, 'SipHash: a fast short-input PRF' (2012):
#' <https://ia.cr/2012/351>.
#'
#' Based on c-siphash by Daniele Nicolodi, David Rheinsberg and Tom Gundersen:
#' <https://github.com/c-util/c-siphash>, and the reference implementation by
#' Jean-Philippe Aumasson and Daniel J. Bernstein:
#' <https://github.com/veorq/SipHash>.
#'
#' @examples
#' siphash13("secret base")
#' siphash13("secret base", convert = FALSE)
#' siphash13("secret", key = "base")
#' siphash13("secret", key = charToRaw("base"))
#'
#' file <- tempfile()
#' cat("secret base", file = file)
#' siphash13(file = file)
#' unlink(file)
#'
#' @export
#'
siphash13 <- function(x, key = NULL, convert = TRUE, file) {
  missing(file) || return(.Call(secretbase_siphash13_file, file, key, convert))
  .Call(secretbase_siphash13, x, key, convert)
}
