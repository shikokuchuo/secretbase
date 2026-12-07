# SHA-3 validates its arguments

    Code
      sha3("secret base", bits = 6)
    Condition
      Error in `sha3()`:
      ! 'bits' must be 224, 256, 384 or 512

---

    Code
      sha3("", convert = 1)
    Condition
      Error in `sha3()`:
      ! 'convert' must be a logical value

---

    Code
      sha3(file = NULL)
    Condition
      Error in `sha3()`:
      ! 'file' must be a character string

# SHA-3 hashes files

    Code
      hash_file(sha3, "", "")
    Condition
      Error in `hash_func()`:
      ! file not found or no read permission at ''

# SHA-3 reports directory read errors on Unix

    Code
      sha3(file = "~/")
    Condition
      Error in `sha3()`:
      ! file read error at '<home>/'

# SHAKE256 validates output length

    Code
      shake256("secret base", bits = 0)
    Condition
      Error in `shake256()`:
      ! 'bits' outside valid range of 8 to 2^24

---

    Code
      shake256("secret base", bits = -1)
    Condition
      Error in `shake256()`:
      ! 'bits' outside valid range of 8 to 2^24

---

    Code
      shake256("secret base", bits = 2^24 + 1)
    Condition
      Error in `shake256()`:
      ! 'bits' outside valid range of 8 to 2^24

# Keccak validates its arguments

    Code
      keccak("secret base", bits = 6)
    Condition
      Error in `keccak()`:
      ! 'bits' must be 224, 256, 384 or 512

# SHA-256 validates its arguments

    Code
      sha256("", convert = 0)
    Condition
      Error in `sha256()`:
      ! 'convert' must be a logical value

---

    Code
      sha256(file = NULL)
    Condition
      Error in `sha256()`:
      ! 'file' must be a character string

# SHA-256 hashes files

    Code
      hash_file(sha256, "", "")
    Condition
      Error in `hash_func()`:
      ! file not found or no read permission at ''

# SHA-256 reports directory read errors on Unix

    Code
      sha256(file = "~/")
    Condition
      Error in `sha256()`:
      ! file read error at '<home>/'

# SHA-256 supports HMAC keys

    Code
      sha256("secret base", key = list())
    Condition
      Error in `sha256()`:
      ! 'key' must be a character string, raw vector or NULL

# SipHash hashes strings with keys

    Code
      siphash13("", key = list())
    Condition
      Error in `siphash13()`:
      ! 'key' must be a character string, raw vector or NULL

# SipHash validates its arguments

    Code
      siphash13("", convert = 0L)
    Condition
      Error in `siphash13()`:
      ! 'convert' must be a logical value

---

    Code
      siphash13(file = NULL)
    Condition
      Error in `siphash13()`:
      ! 'file' must be a character string

# SipHash hashes files

    Code
      hash_file(siphash13, "", "")
    Condition
      Error in `hash_func()`:
      ! file not found or no read permission at ''

# SipHash reports directory read errors on Unix

    Code
      siphash13(file = "~/")
    Condition
      Error in `siphash13()`:
      ! file read error at '<home>/'

