
<!-- README.md is generated from README.Rmd. Please edit that file -->

# secretbase

<!-- badges: start -->

[![CRAN
status](https://www.r-pkg.org/badges/version/secretbase?color=17411d)](https://CRAN.R-project.org/package=secretbase)
[![secretbase status
badge](https://shikokuchuo.r-universe.dev/badges/secretbase)](https://shikokuchuo.r-universe.dev/secretbase)
[![R-CMD-check](https://github.com/shikokuchuo/secretbase/actions/workflows/R-CMD-check.yaml/badge.svg)](https://github.com/shikokuchuo/secretbase/actions/workflows/R-CMD-check.yaml)
[![Codecov test
coverage](https://codecov.io/gh/shikokuchuo/secretbase/graph/badge.svg)](https://app.codecov.io/gh/shikokuchuo/secretbase)
<!-- badges: end -->

      ________  
     /\ sec   \
    /  \ ret   \
    \  /  base /
     \/_______/

Fast, memory-efficient streaming hashes, binary/text encoding, and
serialization.

Hashes strings and raw vectors directly. Streams objects through R
serialization and files larger than memory.

| Functions                      | Purpose                              |
|--------------------------------|--------------------------------------|
| `sha3()` `sha256()` `keccak()` | Cryptographic hashes                 |
| `shake256()`                   | Extendable-output function (XOF)     |
| `siphash13()`                  | Fast keyed pseudorandom function     |
| `base64enc()` `base64dec()`    | Base64, including URL-safe base64url |
| `base58enc()` `base58dec()`    | Base58 with checksum                 |
| `cborenc()` `cbordec()`        | CBOR serialization                   |
| `jsonenc()` `jsondec()`        | JSON serialization                   |
| `yamlenc()` `yamldec()`        | Minimal YAML serialization           |

### Installation

``` r
install.packages("secretbase")
```

``` r
library(secretbase)
```

### Hash Functions

#### SHA-3

Set `bits` to `224`, `256`, `384` or `512`:

``` r
sha3("secret base")
#> [1] "a721d57570e7ce366adee2fccbe9770723c6e3622549c31c7cab9dbb4a795520"
sha3("secret base", convert = FALSE)
#>  [1] a7 21 d5 75 70 e7 ce 36 6a de e2 fc cb e9 77 07 23 c6 e3 62 25 49 c3 1c 7c
#> [26] ab 9d bb 4a 79 55 20
sha3("秘密の基地の中", bits = 512L)
#> [1] "e30cdc73f6575c40d55b5edc8eb4f97940f5ca491640b41612e02a05f3e59dd9c6c33f601d8d7a8e2ca0504b8c22f7bc69fa8f10d7c01aab392781ff4ae1e610"
```

#### SHA-256

``` r
sha256("secret base")
#> [1] "1951c1ca3d50e95e6ede2b1c26fefd0f0e8eba1e51a837f8ccefb583a2b686fe"
```

For HMAC, supply a character string or raw vector as `key`:

``` r
sha256("secret base", key = "秘密の基地の中")
#> [1] "ec58099ab21325e792bef8f1aafc0a70e1a7227463cfc410931112705d753392"
```

#### Keccak

``` r
keccak("secret base", bits = 384L)
#> [1] "c82bae24175676028e44aa08b9e2424311847adb0b071c68c7ea47edf049b0e935ddd2fc7c499333bccc08c7eb7b1203"
```

#### SHAKE256

Supports arbitrary output sizes. Use `bits = 32L` and `convert = NA` for
a deterministic integer seed for R’s random number generators:

``` r
shake256("秘密の基地の中", bits = 32L, convert = NA)
#> [1] 2000208511
```

For parallel computing, these seeds make overlap between random streams
negligible. This helps when recursive streams are too costly or cannot
preserve reproducibility. <sup>\[1\]</sup>

#### SipHash

SipHash-1-3 is a fast keyed pseudorandom function. Supply up to 16 bytes
(128 bits) as `key`: <sup>\[2\]</sup>

``` r
siphash13("secret base", key = "秘密の基地の中")
#> [1] "a1f0a751892cc7dd"
```

### Streaming

All hash functions stream R objects and files. Strings and raw vectors
are hashed directly. Other objects use portable R serialization version
3 (big-endian) without allocating the serialized object.

``` r
sha3(data.frame(a = 1, b = 2), bits = 224L)
#> [1] "03778aad53bff7dd68caab94374bba6f07cea235fb97b3c52cf612e9"
sha3(NULL)
#> [1] "b3e37e4c5def1bfb2841b79ef8503b83d1fed46836b5b913d7c16de92966dcee"
```

Files are hashed incrementally and can exceed available memory:

``` r
file <- tempfile()
cat("secret base", file = file)
sha3(file = file)
#> [1] "a721d57570e7ce366adee2fccbe9770723c6e3622549c31c7cab9dbb4a795520"
```

### Encoding

#### Base64

``` r
base64enc("secret base")
#> [1] "c2VjcmV0IGJhc2U="
base64dec(base64enc("secret base"))
#> [1] "secret base"
base64enc(as.raw(c(1L, 2L, 4L)), convert = FALSE)
#> [1] 41 51 49 45
base64dec(base64enc(data.frame()), convert = NA)
#> data frame with 0 columns and 0 rows
```

Use `url = TRUE` for unpadded URL-safe base64url (RFC 4648 section 5):

``` r
base64enc("secret base", url = TRUE)
#> [1] "c2VjcmV0IGJhc2U"
base64dec(base64enc("secret base", url = TRUE), url = TRUE)
#> [1] "secret base"
```

#### Base58

Uses a 4-byte double-SHA-256 checksum, validated during decoding:

``` r
base58enc("secret base")
#> [1] "4EFRHUcj9ookBnv1yX9Gt"
base58dec(base58enc("secret base"))
#> [1] "secret base"
base58enc(as.raw(c(1L, 2L, 4L)), convert = FALSE)
#> [1] 33 44 56 41 66 71 55 64 77
base58dec(base58enc(data.frame()), convert = NA)
#> data frame with 0 columns and 0 rows
```

### Serialization

#### CBOR

Compact binary serialization (RFC 8949) for scalars, vectors, and lists.
Named lists become maps:

``` r
cborenc(list(a = 1L, b = "hello", c = TRUE))
#>  [1] a3 61 61 01 61 62 65 68 65 6c 6c 6f 61 63 f5
cbordec(cborenc(list(a = 1L, b = "hello", c = TRUE)))
#> $a
#> [1] 1
#> 
#> $b
#> [1] "hello"
#> 
#> $c
#> [1] TRUE
```

#### JSON

Minimal JSON for HTTP API request and response bodies:

``` r
jsonenc(list(name = "John", age = 30L, active = TRUE))
#> [1] "{\"name\":\"John\",\"age\":30,\"active\":true}"
jsondec('{"name": "John", "age": 30, "active": true}')
#> $name
#> [1] "John"
#> 
#> $age
#> [1] 30
#> 
#> $active
#> [1] TRUE
```

#### YAML

Minimal YAML for block mappings, sequences, and scalars:

``` r
yaml <- yamlenc(list(name = "example", active = TRUE, values = 1:3))
yamldec(yaml)
#> $name
#> [1] "example"
#> 
#> $active
#> [1] TRUE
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
```

### Implementation

The SHA-3 Secure Hash Standard was published by the National Institute
of Standards and Technology (NIST) in 2015 at
[doi:10.6028/NIST.FIPS.202](https://dx.doi.org/10.6028/NIST.FIPS.202).
SHA-3 is based on the Keccak algorithm, designed by G. Bertoni, J.
Daemen, M. Peeters and G. Van Assche.

The SHA-256 Secure Hash Standard was published by NIST in 2002 at
<https://csrc.nist.gov/publications/fips/fips180-2/fips180-2.pdf>.

The SHA-256, SHA-3, Keccak, and base64 implementations are based on
those by the ‘Mbed TLS’ Trusted Firmware Project at
<https://www.trustedfirmware.org/projects/mbed-tls>.

The SipHash family of pseudo-random functions by Jean-Philippe Aumasson
and Daniel J. Bernstein was published in 2012 at
<https://ia.cr/2012/351>. <sup>\[2\]</sup>

The SipHash implementation is based on that of Daniele Nicolodi, David
Rheinsberg and Tom Gundersen at <https://github.com/c-util/c-siphash>,
which is in turn based on the reference implementation by Jean-Philippe
Aumasson and Daniel J. Bernstein released to the public domain at
<https://github.com/veorq/SipHash>.

The base58 implementation is based on ‘libbase58’ by Luke Dashjr at
<https://github.com/luke-jr/libbase58>.

The CBOR implementation follows RFC 8949, *“Concise Binary Object
Representation (CBOR)”*, available at
<https://www.rfc-editor.org/info/rfc8949/>.

The JSON implementation is not fully compliant with RFC 8259, *“The
JavaScript Object Notation (JSON) Data Interchange Format”*, available
at <https://www.rfc-editor.org/info/rfc8259/>.

The YAML implementation supports a subset of YAML 1.2, including the
core schema, and is not fully compliant with the specification at
<https://yaml.org/spec/1.2.2/>.

### References

\[1\] Pierre L’Ecuyer, David Munger, Boris Oreshkin and Richard Simard
(2017), *“Random numbers for parallel computers: Requirements and
methods, with emphasis on GPUs”*, Mathematics and Computers in
Simulation, 135, 3-17.
[doi:10.1016/j.matcom.2016.05.005](https://doi.org/10.1016/j.matcom.2016.05.005).

\[2\] Jean-Philippe Aumasson and Daniel J. Bernstein (2012), *“SipHash:
a fast short-input PRF”*, Cryptology ePrint Archive, Paper 2012/351.
<https://ia.cr/2012/351>.

–

### Links

◈ secretbase R package: <https://shikokuchuo.net/secretbase/>

Mbed TLS website:
<https://www.trustedfirmware.org/projects/mbed-tls><br /> SipHash
streaming implementation: <https://github.com/c-util/c-siphash><br />
SipHash reference implementation:
<https://github.com/veorq/SipHash><br /> libbase58:
<https://github.com/luke-jr/libbase58><br /> CBOR RFC 8949:
<https://www.rfc-editor.org/info/rfc8949/><br /> JSON RFC 8259:
<https://www.rfc-editor.org/info/rfc8259/><br /> YAML 1.2 specification:
<https://yaml.org/spec/1.2.2/>

Participation is governed by the [Contributor Code of
Conduct](https://shikokuchuo.net/secretbase/CODE_OF_CONDUCT.html).
