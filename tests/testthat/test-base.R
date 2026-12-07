test_that("base64 encodes and decodes strings, raw vectors, and serialized objects", {
  expect_type(base64enc(c("secret", "base")), "character")
  expect_type(base64enc(data.frame(), convert = FALSE), "raw")
  expect_type(base64dec(base64enc(as.raw(c(1L, 2L)), convert = FALSE), convert = FALSE), "raw")
  expect_type(base64dec(base64enc(c(1L, 2L)), convert = NA), "integer")
  expect_identical(base64enc(double(1e5), convert = FALSE)[1e5], as.raw(0x41))
  expect_equal(base64enc("secret base"), "c2VjcmV0IGJhc2U=")
  expect_equal(base64dec("c2VjcmV0IGJhc2U= \r\n"), "secret base")
  expect_equal(base64dec(base64enc("secret base")), "secret base")
  expect_equal(base64enc("s"), "cw==")
  expect_equal(base64dec("c2VjcmV0"), "secret")
  expect_equal(base64enc(as.raw(c(0xfb, 0xff))), "+/8=")
  expect_equal(base64enc(""), base64dec(""))
})

test_that("base64 rejects invalid arguments and input", {
  expect_snapshot(base64dec(base64enc(data.frame())), error = TRUE)
  expect_snapshot(base64enc("", convert = 0), error = TRUE)
  expect_snapshot(base64dec("", convert = 1L), error = TRUE)
  expect_snapshot(base64dec("__"), error = TRUE)
  expect_snapshot(base64dec(404), error = TRUE)
  expect_snapshot(base64dec("c2Vjcm V0IGJhc2U="), error = TRUE)
  expect_snapshot(base64dec("c==="), error = TRUE)
  expect_snapshot(base64dec("c=2="), error = TRUE)
})

test_that("base64url encodes and decodes URL-safe data", {
  expect_equal(base64enc("secret base", url = NA), "c2VjcmV0IGJhc2U")
  expect_equal(base64enc("s", url = TRUE), "cw")
  expect_equal(base64enc(as.raw(c(0xfb, 0xff)), url = TRUE), "-_8")
  expect_equal(base64dec(base64enc("s", url = TRUE), url = TRUE), "s")
  expect_equal(base64dec(base64enc("secret base", url = TRUE), url = TRUE), "secret base")
  expect_identical(
    base64dec(base64enc(as.raw(c(0xfb, 0xff)), url = TRUE), convert = FALSE, url = TRUE),
    as.raw(c(0xfb, 0xff))
  )
})

test_that("base64url rejects invalid arguments and input", {
  expect_snapshot(base64dec("", url = "x"), error = TRUE)
  expect_snapshot(base64dec("+/8", url = TRUE), error = TRUE)
  expect_snapshot(base64dec("-_8=", url = TRUE), error = TRUE)
  expect_snapshot(base64dec("c2VjcmV0a", url = TRUE), error = TRUE)
})

test_that("Base58Check round trips data and raw vectors", {
  expect_type(base58enc(sha256("", convert = FALSE)), "character")
  expect_type(base58enc(data.frame(), convert = FALSE), "raw")
  expect_type(base58dec(base58enc("secret base")), "character")
  expect_type(base58dec(base58enc(as.raw(c(1L, 2L))), convert = FALSE), "raw")
  expect_type(base58dec(base58enc(c(1L, 2L)), convert = NA), "integer")
  expect_equal(base58dec(base58enc("secret base")), "secret base")
  expect_identical(
    base58dec(base58enc(sha256("test", convert = FALSE)), convert = FALSE),
    sha256("test", convert = FALSE)
  )
  expect_identical(base58dec(base58enc(as.raw(c(1, 2, 3))), convert = FALSE), as.raw(c(1, 2, 3)))
  expect_identical(base58dec(charToRaw(base58enc("test")), convert = FALSE), charToRaw("test"))
  expect_identical(base58dec(base58enc(as.raw(c(0, 0, 1))), convert = FALSE), as.raw(c(0, 0, 1)))
  expect_identical(base58dec(base58enc(raw(0)), convert = FALSE), raw(0))
})

test_that("Base58Check rejects invalid arguments and input", {
  expect_snapshot(base58enc("test", convert = 0), error = TRUE)
  expect_snapshot(base58dec("invalid"), error = TRUE)
  expect_snapshot(base58dec(""), error = TRUE)
  expect_snapshot(base58dec("111"), error = TRUE)
  expect_snapshot(base58dec("1111"), error = TRUE)
  expect_snapshot(base58dec(404), error = TRUE)
  expect_snapshot(base58dec(base58enc("test"), convert = 1L), error = TRUE)
  expect_snapshot(base58dec("\x80"), error = TRUE)
})

test_that("CBOR round trips R data structures", {
  expect_type(cborenc(NULL), "raw")
  expect_identical(cbordec(cborenc(NULL)), NULL)
  expect_equal(cbordec(cborenc(TRUE)), TRUE)
  expect_equal(cbordec(cborenc(FALSE)), FALSE)
  expect_identical(cbordec(cborenc(c(TRUE, FALSE, NA))), list(TRUE, FALSE, NA))
  expect_equal(cbordec(cborenc(3.14)), 3.14, tolerance = 0)
  expect_equal(cbordec(cborenc("hello")), "hello")
  expect_identical(cbordec(cborenc(as.raw(1:10))), as.raw(1:10))
  expect_identical(cbordec(cborenc(1:3)), as.list(1:3))
  expect_identical(cbordec(cborenc(c("a", "b"))), as.list(c("a", "b")))
  expect_identical(cbordec(cborenc(list(1L, "a", TRUE))), list(1L, "a", TRUE))
  expect_identical(cbordec(cborenc(list(a = 1L, b = "test"))), list(a = 1L, b = "test"))
  nested <- list(outer = list(inner = list(value = 42L)), data = as.raw(0:3))
  expect_identical(cbordec(cborenc(nested)), nested)
  expect_identical(cbordec(cborenc(raw(0))), raw(0))
  expect_identical(cbordec(cborenc(list())), list())
  expect_equal(cbordec(cborenc("")), "")
  expect_equal(cbordec(cborenc(2147483648)), 2147483648, tolerance = 0)
  expect_equal(cbordec(cborenc(-2147483649)), -2147483649, tolerance = 0)
  expect_identical(cbordec(cborenc(NA)), NA)
  expect_identical(cbordec(cborenc(NA_integer_)), NA)
  expect_identical(cbordec(cborenc(NA_real_)), NA)
  expect_identical(cbordec(cborenc(NA_character_)), NA)
  expect_true(is.nan(cbordec(cborenc(NaN))))
  expect_equal(cbordec(cborenc(Inf)), Inf)
  expect_equal(cbordec(cborenc(-Inf)), -Inf)
  expect_equal(cbordec(cborenc("caf\u00e9")), "caf\u00e9")
  expect_equal(cbordec(cborenc("\U0001F600")), "\U0001F600")
  expect_equal(cbordec(cborenc(.Machine$integer.max)), .Machine$integer.max, tolerance = 0)
  expect_equal(cbordec(cborenc(-.Machine$integer.max)), -.Machine$integer.max, tolerance = 0)
  large <- rep(as.raw(0:255), 20)
  expect_identical(cbordec(cborenc(large)), large)
  expect_equal(cbordec(cborenc(255L)), 255L, tolerance = 0)
  expect_equal(cbordec(cborenc(256L)), 256L, tolerance = 0)
  expect_equal(cbordec(cborenc(65535L)), 65535L, tolerance = 0)
  expect_equal(cbordec(cborenc(65536L)), 65536L, tolerance = 0)
  expect_equal(cbordec(cborenc(-25L)), -25L, tolerance = 0)
  expect_equal(cbordec(cborenc(-257L)), -257L, tolerance = 0)
  expect_identical(cbordec(cborenc(c(1L, NA, 3L))), list(1L, NA, 3L))
  expect_identical(cbordec(cborenc(c(1.5, NA, 2.5))), list(1.5, NA, 2.5))
  expect_identical(cbordec(cborenc(c("a", NA, "b"))), list("a", NA, "b"))
  expect_identical(cbordec(as.raw(c(0xfa, 0x41, 0x20, 0x00, 0x00))), 10)
  expect_identical(
    cbordec(as.raw(c(0x1b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00))),
    4294967296
  )
  expect_identical(
    cbordec(as.raw(c(0x3b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00))),
    -4294967297
  )
  expect_type(cbordec(as.raw(c(0x1a, 0x80, 0x00, 0x00, 0x00))), "double")
  expect_identical(cbordec(as.raw(c(0x01, 0xff))), 1L)
})

test_that("CBOR rejects unsupported and truncated input", {
  expect_snapshot(cborenc(function() {}), error = TRUE)
  expect_snapshot(cbordec(raw(0)), error = TRUE)
  expect_snapshot(cbordec("test"), error = TRUE)
  expect_snapshot(cbordec(as.raw(c(0x19, 0x01))), error = TRUE)
  expect_snapshot(cbordec(as.raw(c(0x1a, 0x01, 0x02))), error = TRUE)
  expect_snapshot(cbordec(as.raw(c(0x1b, 0x01))), error = TRUE)
  expect_snapshot(cbordec(as.raw(0x1c)), error = TRUE)
  expect_snapshot(cbordec(as.raw(0xc0)), error = TRUE)
  expect_snapshot(cbordec(as.raw(0xe0)), error = TRUE)
  expect_snapshot(cbordec(as.raw(c(0xa1, 0x01, 0x01))), error = TRUE)
  expect_snapshot(cbordec(as.raw(c(0x42, 0x01))), error = TRUE)
  expect_snapshot(cbordec(as.raw(c(0x62, 0x61))), error = TRUE)
  expect_snapshot(cbordec(as.raw(c(0xfb, 0x01))), error = TRUE)
  expect_snapshot(cbordec(as.raw(c(0xfa, 0x01))), error = TRUE)
  expect_snapshot(cbordec(as.raw(c(0xf9, 0x01))), error = TRUE)
  expect_snapshot(cbordec(as.raw(c(0xa1, 0x62, 0x61))), error = TRUE)
  expect_snapshot(cbordec(as.raw(c(rep(0x81, 513), 0x00))), error = TRUE)
})

test_that("CBOR matches RFC 8949 Appendix A vectors", {
  expect_identical(cborenc(0L), as.raw(0x00))
  expect_identical(cborenc(1L), as.raw(0x01))
  expect_identical(cborenc(10L), as.raw(0x0a))
  expect_identical(cborenc(23L), as.raw(0x17))
  expect_identical(cborenc(24L), as.raw(c(0x18, 0x18)))
  expect_identical(cborenc(25L), as.raw(c(0x18, 0x19)))
  expect_identical(cborenc(100L), as.raw(c(0x18, 0x64)))
  expect_identical(cborenc(1000L), as.raw(c(0x19, 0x03, 0xe8)))
  expect_identical(cborenc(1000000L), as.raw(c(0x1a, 0x00, 0x0f, 0x42, 0x40)))
  expect_identical(cborenc(-1L), as.raw(0x20))
  expect_identical(cborenc(-10L), as.raw(0x29))
  expect_identical(cborenc(-100L), as.raw(c(0x38, 0x63)))
  expect_identical(cborenc(-1000L), as.raw(c(0x39, 0x03, 0xe7)))
  expect_identical(cborenc(raw(0)), as.raw(0x40))
  expect_identical(
    cborenc(as.raw(c(0x01, 0x02, 0x03, 0x04))),
    as.raw(c(0x44, 0x01, 0x02, 0x03, 0x04))
  )
  expect_identical(cborenc(""), as.raw(0x60))
  expect_identical(cborenc("a"), as.raw(c(0x61, 0x61)))
  expect_identical(cborenc("IETF"), as.raw(c(0x64, 0x49, 0x45, 0x54, 0x46)))
  expect_identical(cborenc("\"\\"), as.raw(c(0x62, 0x22, 0x5c)))
  expect_identical(cborenc("\u00fc"), as.raw(c(0x62, 0xc3, 0xbc)))
  expect_identical(cborenc("\u6c34"), as.raw(c(0x63, 0xe6, 0xb0, 0xb4)))
  expect_identical(cborenc("\U00010151"), as.raw(c(0x64, 0xf0, 0x90, 0x85, 0x91)))
  expect_identical(cborenc(list()), as.raw(0x80))
  expect_identical(cborenc(list(1L, 2L, 3L)), as.raw(c(0x83, 0x01, 0x02, 0x03)))
  expect_identical(
    cborenc(list(1L, list(2L, 3L), list(4L, 5L))),
    as.raw(c(0x83, 0x01, 0x82, 0x02, 0x03, 0x82, 0x04, 0x05))
  )
  expect_identical(
    cborenc(as.list(1:25)),
    as.raw(c(
      0x98,
      0x19,
      0x01,
      0x02,
      0x03,
      0x04,
      0x05,
      0x06,
      0x07,
      0x08,
      0x09,
      0x0a,
      0x0b,
      0x0c,
      0x0d,
      0x0e,
      0x0f,
      0x10,
      0x11,
      0x12,
      0x13,
      0x14,
      0x15,
      0x16,
      0x17,
      0x18,
      0x18,
      0x18,
      0x19
    ))
  )
  expect_identical(cborenc(setNames(list(), character(0))), as.raw(0xa0))
  expect_identical(
    cborenc(list(a = 1L, b = list(2L, 3L))),
    as.raw(c(0xa2, 0x61, 0x61, 0x01, 0x61, 0x62, 0x82, 0x02, 0x03))
  )
  expect_identical(
    cborenc(list(a = "A", b = "B", c = "C", d = "D", e = "E")),
    as.raw(c(
      0xa5,
      0x61,
      0x61,
      0x61,
      0x41,
      0x61,
      0x62,
      0x61,
      0x42,
      0x61,
      0x63,
      0x61,
      0x43,
      0x61,
      0x64,
      0x61,
      0x44,
      0x61,
      0x65,
      0x61,
      0x45
    ))
  )
  expect_identical(cborenc(FALSE), as.raw(0xf4))
  expect_identical(cborenc(TRUE), as.raw(0xf5))
  expect_identical(cborenc(NULL), as.raw(0xf6))
  expect_identical(cbordec(as.raw(0xf7)), NA)
  expect_identical(cbordec(as.raw(c(0xfa, 0x47, 0xc3, 0x50, 0x00))), 100000.0)
  expect_identical(cbordec(as.raw(c(0xfb, 0x3f, 0xf1, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9a))), 1.1)
  expect_identical(cbordec(as.raw(c(0xfb, 0xc0, 0x10, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66))), -4.1)
  expect_identical(cbordec(as.raw(c(0xfa, 0x7f, 0x80, 0x00, 0x00))), Inf)
  expect_identical(cbordec(as.raw(c(0xfb, 0x7f, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))), Inf)
  expect_identical(cbordec(as.raw(c(0xfa, 0xff, 0x80, 0x00, 0x00))), -Inf)
  expect_identical(cbordec(as.raw(c(0xfb, 0xff, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))), -Inf)
  expect_true(is.nan(cbordec(as.raw(c(0xfa, 0x7f, 0xc0, 0x00, 0x00)))))
  expect_true(is.nan(cbordec(as.raw(c(0xfb, 0x7f, 0xf8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)))))
  expect_identical(cbordec(as.raw(c(0xf9, 0x00, 0x00))), 0)
  expect_identical(cbordec(as.raw(c(0xf9, 0x80, 0x00))), 0)
  expect_identical(cbordec(as.raw(c(0xf9, 0x3c, 0x00))), 1)
  expect_identical(cbordec(as.raw(c(0xf9, 0x3e, 0x00))), 1.5)
  expect_identical(cbordec(as.raw(c(0xf9, 0x7b, 0xff))), 65504)
  expect_identical(cbordec(as.raw(c(0xf9, 0x04, 0x00))), 0.00006103515625)
  expect_identical(cbordec(as.raw(c(0xf9, 0xc4, 0x00))), -4)
  expect_identical(cbordec(as.raw(c(0xf9, 0x7c, 0x00))), Inf)
  expect_identical(cbordec(as.raw(c(0xf9, 0xfc, 0x00))), -Inf)
  expect_true(is.nan(cbordec(as.raw(c(0xf9, 0x7e, 0x00)))))
  expect_identical(
    cbordec(as.raw(c(0x82, 0x61, 0x61, 0xa1, 0x61, 0x62, 0x61, 0x63))),
    list("a", list(b = "c"))
  )
})

test_that("JSON encodes R data structures and escapes controls", {
  expect_type(jsonenc(list(key = "value")), "character")
  expect_identical(jsonenc(list(key = "value")), '{"key":"value"}')
  expect_identical(jsonenc(list(a = "1", b = "2")), '{"a":"1","b":"2"}')
  expect_identical(jsonenc(structure(list(), names = character())), '{}')
  expect_identical(jsonenc(list(num = 123L)), '{"num":123}')
  expect_identical(jsonenc(list(neg = -42L)), '{"neg":-42}')
  expect_identical(jsonenc(list(zero = 0L)), '{"zero":0}')
  expect_equal(jsonenc(list(float = 3.14)), '{"float":3.14}')
  expect_identical(jsonenc(list(bool = TRUE)), '{"bool":true}')
  expect_identical(jsonenc(list(bool = FALSE)), '{"bool":false}')
  expect_identical(jsonenc(list(val = NULL)), '{"val":null}')
  expect_identical(jsonenc(list(val = NA)), '{"val":null}')
  expect_identical(jsonenc(list(val = NA_character_)), '{"val":null}')
  expect_identical(jsonenc(list(nested = list(a = 1))), '{"nested":{"a":1}}')
  expect_identical(jsonenc(list(arr = list(1, 2, 3))), '{"arr":[1,2,3]}')
  expect_identical(jsonenc(list(esc = "line1\nline2")), '{"esc":"line1\\nline2"}')
  expect_identical(jsonenc(list(esc = "col1\tcol2")), '{"esc":"col1\\tcol2"}')
  expect_identical(jsonenc(list(esc = "return\rhere")), '{"esc":"return\\rhere"}')
  expect_identical(jsonenc(list(quote = 'say "hi"')), '{"quote":"say \\"hi\\""}')
  expect_identical(jsonenc(list(p = "c:\\d")), '{"p":"c:\\\\d"}')
  expect_identical(jsonenc(c(1, 2, 3)), "[1,2,3]")
  expect_identical(jsonenc("string"), '"string"')
  expect_identical(jsonenc(1L), "1")
  expect_identical(jsonenc(TRUE), "true")
  expect_identical(jsonenc(NULL), "null")
  expect_identical(jsonenc(list(1, 2, 3)), "[1,2,3]")
  expect_identical(jsonenc(list("a", "b")), '["a","b"]')
  expect_identical(jsonenc(list()), "[]")
  expect_identical(jsonenc(list(1, "a", TRUE, NULL)), '[1,"a",true,null]')
  expect_identical(jsonenc(list(nums = 1:3)), '{"nums":[1,2,3]}')
  expect_identical(jsonenc(list(floats = c(1.5, 2.5))), '{"floats":[1.5,2.5]}')
  expect_identical(jsonenc(list(strs = c("a", "b", "c"))), '{"strs":["a","b","c"]}')
  expect_identical(jsonenc(list(bools = c(TRUE, FALSE, TRUE))), '{"bools":[true,false,true]}')
  expect_identical(jsonenc(list(mix = c(1L, NA_integer_, 3L))), '{"mix":[1,null,3]}')
  expect_identical(jsonenc(list(mix = c(1.0, NA_real_, 3.0))), '{"mix":[1,null,3]}')
  expect_identical(jsonenc(list(mix = c("a", NA_character_, "c"))), '{"mix":["a",null,"c"]}')
  expect_identical(jsonenc(list(mix = c(TRUE, NA, FALSE))), '{"mix":[true,null,false]}')
  expect_identical(jsonenc(list(empty = integer(0))), '{"empty":[]}')
  expect_identical(jsonenc(list(empty = character(0))), '{"empty":[]}')
  expect_identical(jsonenc(list(empty = numeric(0))), '{"empty":[]}')
  expect_identical(jsonenc(list(empty = logical(0))), '{"empty":[]}')
  expect_identical(jsonenc(list(fun = function() {})), '{"fun":null}')
  expect_match(jsonenc(list(text = paste0("a", rawToChar(as.raw(1)), "b"))), "\\\\u0001")
  expect_match(jsonenc(list(text = paste0("a", rawToChar(as.raw(31)), "b"))), "\\\\u001f")
})

test_that("JSON decodes scalar and structured values", {
  expect_equal(jsondec('{"key":"value"}')[["key"]], "value")
  expect_identical(jsondec('{"a":"1","b":"2"}'), list(a = "1", b = "2"))
  expect_identical(jsondec('{"key":"value:with:colons"}')[["key"]], "value:with:colons")
  expect_identical(jsondec('{"key":"value,with,commas"}')[["key"]], "value,with,commas")
  expect_identical(jsondec('{}'), list())
  expect_identical(jsondec(''), list())
  expect_identical(jsondec('not json'), list())
  expect_identical(jsondec('{a}'), list())
  expect_identical(jsondec('{a,b}'), list())
  expect_identical(jsondec('[a,b]'), list())
  expect_identical(jsondec('[1,a,3]'), list())
  expect_equal(jsondec('[1,2,3]')[[2]], 2, tolerance = 0)
  expect_identical(jsondec('[1,"a",true,null]'), list(1, "a", TRUE, NULL))
  expect_identical(jsondec('"bare string"'), "bare string")
  expect_identical(jsondec('123'), 123)
  expect_identical(jsondec('true'), TRUE)
  expect_identical(jsondec('false'), FALSE)
  expect_null(jsondec('null'))
  expect_identical(jsondec('  "with whitespace"  '), "with whitespace")
  expect_identical(jsondec('-42.5'), -42.5)
  expect_identical(jsondec('1.5e-3'), 0.0015)
  expect_type(jsondec(charToRaw('{"key":"value"}')), "list")
  expect_equal(jsondec(charToRaw('{"key":"value"}'))[["key"]], "value")
  expect_identical(jsondec(NULL), list())
  expect_identical(jsondec(123), list())
  expect_equal(jsondec('{"num":123}')[["num"]], 123, tolerance = 0)
  expect_equal(jsondec('{"float":3.14}')[["float"]], 3.14, tolerance = 0)
  expect_equal(jsondec('{"neg":-42}')[["neg"]], -42, tolerance = 0)
  expect_equal(jsondec('{"exp":1.5e-3}')[["exp"]], 0.0015, tolerance = 0)
  expect_equal(jsondec('{"zero":0}')[["zero"]], 0, tolerance = 0)
  expect_true(jsondec('{"bool":true}')[["bool"]])
  expect_false(jsondec('{"bool":false}')[["bool"]])
  expect_null(jsondec('{"val":null}')[["val"]])
  expect_type(jsondec('{"nested":{"a":1,"b":2}}')[["nested"]], "list")
  expect_equal(
    jsondec('{"deep":{"level1":{"level2":3}}}')[["deep"]][["level1"]][["level2"]],
    3,
    tolerance = 0
  )
  expect_equal(jsondec('{"arr":[1,2,3]}')[["arr"]][[2]], 2, tolerance = 0)
  expect_equal(jsondec('{"mixed":["text",123,true,null]}')[["mixed"]][[1]], "text")
  expect_null(jsondec('{"mixed":["text",123,true,null]}')[["mixed"]][[4]])
  expect_length(jsondec('{"empty":[]}')[["empty"]], 0)
  expect_equal(
    jsondec('{"objects":[{"id":1},{"id":2}]}')[["objects"]][[2]][["id"]],
    2,
    tolerance = 0
  )
  expect_equal(jsondec('{"esc":"line1\\nline2"}')[["esc"]], "line1\nline2")
  expect_equal(jsondec('{"esc":"col1\\tcol2"}')[["esc"]], "col1\tcol2")
  expect_equal(jsondec('{"esc":"return\\rhere"}')[["esc"]], "return\rhere")
  expect_equal(jsondec('{"quote":"say \\"hi\\""}')[["quote"]], 'say "hi"')
  expect_null(jsondec('{"t":tru}')[["t"]])
  expect_null(jsondec('{"f":fals}')[["f"]])
  expect_null(jsondec('{"n":nul}')[["n"]])
  expect_null(jsondec('{"x":@}')[["x"]])
  rawjson <- as.raw(c(0x7b, 0x22, 0x70, 0x22, 0x3a, 0x22, 0x63, 0x3a, 0x5c, 0x5c, 0x64, 0x22, 0x7d))
  expect_equal(jsondec(rawjson)[["p"]], "c:\\d")
  expect_equal(jsondec('{"esc":"hello\\bworld"}')[["esc"]], "hello\bworld")
  expect_equal(jsondec('{"esc":"page1\\fpage2"}')[["esc"]], "page1\fpage2")
  expect_match(jsonenc(list(text = "a\bb")), "\\\\b")
  expect_match(jsonenc(list(text = "a\fb")), "\\\\f")
  expect_equal(jsondec('  {  "key"  :  "value"  }  ')[["key"]], "value")
  expect_equal(jsondec('{\n"key"\t:\r"value"\n}')[["key"]], "value")
  expect_identical(jsondec(jsonenc(list(a = 1, b = "test"))), list(a = 1, b = "test"))
  expect_identical(jsondec(jsonenc(list(nested = list(x = TRUE))))[["nested"]][["x"]], TRUE)
})

test_that("JSON enforces its nesting limit", {
  make_nested <- function(d) {
    paste0(paste(rep('{"a":', d), collapse = ""), "1", paste(rep("}", d), collapse = ""))
  }
  expect_type(jsondec(make_nested(100)), "list")
  expect_type(jsondec(make_nested(512)), "list")
  expect_snapshot(jsondec(make_nested(513)), error = TRUE)
})

test_that("JSON handles escaped backslashes and malformed input", {
  expect_equal(jsondec('{"k":"a\\\\"}')[["k"]], "a\\")
  expect_identical(jsondec('{"k1":"a\\\\","k2":"b"}'), list(k1 = "a\\", k2 = "b"))
  expect_equal(jsondec('{"k":"\\\\\\\\"}')[["k"]], "\\\\")
  expect_equal(jsondec('{"k":"test\\\\"}')[["k"]], "test\\")
  expect_identical(
    jsondec('{"a":"x\\\\","b":"y\\\\","c":"z"}'),
    list(a = "x\\", b = "y\\", c = "z")
  )
  expect_identical(jsondec('{"key'), list())
  expect_identical(jsondec('{"key"'), list())
  expect_identical(jsondec('{"key":'), list())
  expect_identical(jsondec('{"key":"val'), list())
  expect_identical(jsondec('{"x":-}'), list())
  expect_identical(jsondec('-'), list())
  expect_identical(jsondec('{"x":--1}'), list())
  expect_identical(jsondec('["a'), list())
  expect_identical(jsondec('{"a":"\\u0000"}'), list())
})

test_that("JSON round trips library and temporary paths", {
  paths <- c(.libPaths(), tempdir())
  expect_identical(jsondec(jsonenc(paths)), as.list(paths))
})

test_that("JSON decodes Unicode escapes and surrogate pairs", {
  skip_if(.Platform$OS.type == "windows" && getRversion() < "4.2")
  expect_equal(jsondec('{"a":"\\u0041"}')[["a"]], "A")
  expect_equal(jsondec('{"a":"\\u00e9"}')[["a"]], "\u00e9")
  expect_equal(jsondec('{"a":"\\u4e2d"}')[["a"]], "\u4e2d")
  expect_equal(jsondec('{"a":"\\u0041\\u0042\\u0043"}')[["a"]], "ABC")
  expect_equal(jsondec('{"\\u006b\\u0065\\u0079":"value"}')[["key"]], "value")
  expect_equal(jsondec('{"a":"\\u00E9"}')[["a"]], "\u00e9")
  expect_equal(jsondec('{"a":"\\u00eF"}')[["a"]], "\u00ef")
  expect_equal(jsondec('{"a":"Hello \\u4e16\\u754c!"}')[["a"]], "Hello \u4e16\u754c!")
  expect_equal(jsondec('{"a":"line1\\u000aline2"}')[["a"]], "line1\nline2")
  expect_equal(charToRaw(jsondec('{"a":"\\u0001"}')[["a"]])[1], as.raw(1))
  expect_equal(Encoding(jsondec('{"a":"\\u00e9"}')[["a"]]), "UTF-8")
  expect_equal(Encoding(names(jsondec('{"\\u00e9":"v"}'))), "UTF-8")
  expect_equal(jsondec('{"a":"\\uD83D\\uDE00"}')[["a"]], "\U0001F600")
  expect_equal(jsondec('{"a":"\\uD83D\\uDCA9"}')[["a"]], "\U0001F4A9")
  expect_equal(jsondec('{"a":"Hi \\uD83D\\uDE00!"}')[["a"]], "Hi \U0001F600!")
  expect_equal(jsondec('{"a":"\\uZZZZ"}')[["a"]], "uZZZZ")
})

test_that("YAML encodes R data structures", {
  expect_identical(yamlenc(list(key = "value")), '"key": "value"\n')
  expect_identical(
    yamlenc(list(a = 1L, b = 2.5, c = TRUE, d = NULL)),
    '"a": 1\n"b": 2.5\n"c": true\n"d": null\n'
  )
  expect_identical(yamlenc(1:3), '- 1\n- 2\n- 3\n')
  expect_identical(yamlenc(c("a", "b")), '- "a"\n- "b"\n')
  expect_identical(yamlenc(list()), '[]\n')
  expect_identical(yamlenc(structure(list(), names = character())), '{}\n')
  expect_identical(yamlenc(integer()), '[]\n')
  expect_identical(yamlenc(NULL), 'null\n')
  expect_identical(yamlenc(NA), 'null\n')
  expect_identical(yamlenc(Inf), '.inf\n')
  expect_identical(yamlenc(-Inf), '-.inf\n')
  expect_identical(yamlenc(NaN), '.nan\n')
  expect_identical(yamlenc(function() {}), 'null\n')
  expect_identical(yamlenc(list(a = list(1L, 2L))), '"a":\n  - 1\n  - 2\n')
  expect_identical(
    yamlenc(list(items = list(list(id = 1L), list(id = 2L)))),
    '"items":\n  -\n    "id": 1\n  -\n    "id": 2\n'
  )
  expect_identical(yamlenc("line1\nline2\t\"\\"), '"line1\\nline2\\t\\"\\\\"\n')
})

test_that("YAML decodes scalars, collections, and raw input", {
  expect_identical(yamldec('key: value'), list(key = "value"))
  expect_identical(yamldec('"a:key": "a # value"'), list(`a:key` = "a # value"))
  expect_identical(yamldec("a: 1\nb: 2.5\nc: -3e2"), list(a = 1, b = 2.5, c = -300))
  expect_identical(yamldec("a: .5\nb: +2\nc: 01"), list(a = 0.5, b = 2, c = 1))
  expect_identical(yamldec("a: 1e\nb: True\nc: yes"), list(a = "1e", b = TRUE, c = "yes"))
  expect_identical(yamldec("a: true\nb: FALSE\nc: True"), list(a = TRUE, b = FALSE, c = TRUE))
  expect_identical(
    yamldec("a: null\nb: ~\nc:\nd: NULL"),
    list(a = NULL, b = NULL, c = NULL, d = NULL)
  )
  expect_identical(
    yamldec("a: 0x10\nb: -0x10\nc: 0o17\nd: +0o10"),
    list(a = 16, b = "-0x10", c = 15, d = "+0o10")
  )
  expect_identical(yamldec("a: 0xGG\nb: 0o8"), list(a = "0xGG", b = "0o8"))
  expect_identical(yamldec("a: .inf\nb: -.Inf\nc: +.INF"), list(a = Inf, b = -Inf, c = Inf))
  expect_true(is.nan(yamldec("a: .NaN")[["a"]]))
  expect_identical(yamldec("-\n- ~\n- []"), list(NULL, NULL, list()))
  expect_identical(yamldec("-"), list(NULL))
  expect_identical(yamldec("- "), list(NULL))
  expect_identical(yamldec('{}'), structure(list(), names = character()))
  expect_identical(yamldec('[]'), list())
  expect_identical(yamldec('plain string'), "plain string")
  expect_identical(yamldec('true'), TRUE)
  expect_null(yamldec('null'))
  expect_identical(yamldec("a: 'it''s ok'"), list(a = "it's ok"))
  expect_identical(yamldec('a: "line1\\nline2\\t\\"\\\\"'), list(a = "line1\nline2\t\"\\"))
  expect_identical(yamldec('a: "\\u0041\\u00e9\\u4e2d"'), list(a = "A\u00e9\u4e2d"))
  expect_identical(yamldec('a: "\\uD83D\\uDE00"'), list(a = "\U0001F600"))
  expect_identical(yamldec('a: "bad\\x20"'), list(a = "bad "))
  expect_identical(
    yamldec('a: "\\a\\v\\e\\ \\N\\_\\L\\P"'),
    list(a = "\u0007\u000b\u001b \u0085\u00a0\u2028\u2029")
  )
  expect_identical(yamldec('a: "\\x41\\xE9\\U0001F600"'), list(a = "A\u00e9\U0001F600"))
  expect_identical(yamldec("a: \"x\\\ty\""), list(a = "x\ty"))
  expect_identical(yamldec("a: \"x\ty\""), list(a = "x\ty"))
  expect_identical(
    yamldec("---\n# comment\na: value # trailing\n\nb: '# not comment'"),
    list(a = "value", b = "# not comment")
  )
  expect_identical(yamldec("---\r\na: 1\r\nb: 2\r\n"), list(a = 1, b = 2))
  expect_identical(yamldec("- a\n- b"), list("a", "b"))
  expect_identical(yamldec("-\n  - a\n  - b"), list(list("a", "b")))
  expect_identical(
    yamldec("items:\n  - id: 1\n    active: true\n  - id: 2\n    active: false"),
    list(items = list(list(id = 1, active = TRUE), list(id = 2, active = FALSE)))
  )
  expect_identical(
    yamldec("- id:\n    nested: value\n  other: 2"),
    list(list(id = list(nested = "value"), other = 2))
  )
  expect_identical(
    yamldec("a:\n- b\n- c\nd:\n  e:\n  - f\n  - g\n  h: 1"),
    list(a = list("b", "c"), d = list(e = list("f", "g"), h = 1))
  )
  expect_identical(yamldec("- a:\n  - x\n  - y\n  b: 1"), list(list(a = list("x", "y"), b = 1)))
  expect_identical(yamldec("a: 1\n- b"), list())
  expect_identical(yamldec("- a\nkey: value"), list())
  expect_identical(yamldec("a:\n  b: 1\n  - c"), list())
  expect_identical(yamldec("a:\n- b\nnot a mapping"), list())
  expect_identical(yamldec("a: 1\na: 2"), list(a = 1, a = 2))
  expect_identical(yamldec(charToRaw("a: value")), list(a = "value"))
  expect_identical(
    yamldec(yamlenc(list(a = 1L, b = "x: y # z", c = list(1L, TRUE, NULL)))),
    list(a = 1, b = "x: y # z", c = list(1, TRUE, NULL))
  )
  expect_identical(Encoding(yamldec('a: "\\u00e9"')[["a"]]), "UTF-8")
  expect_identical(Encoding(names(yamldec('"\\u00e9": value'))), "UTF-8")
  expect_null(yamldec(''))
  expect_null(yamldec('# comment only'))
  expect_null(yamldec('---'))
  expect_null(yamldec('--- # comment\n'))
  expect_null(yamldec('---\n...\n'))
  expect_null(yamldec('...'))
  expect_null(yamldec(raw()))
  expect_identical(yamldec('---\n  ...'), list())
  expect_identical(yamldec('---\n...\na: 1'), list())
  expect_identical(yamldec(NULL), list())
  expect_identical(yamldec(123), list())
  expect_identical(yamldec(c("a: 1", "b: 2")), list())
  expect_identical(yamldec(NA_character_), list())
  expect_identical(yamldec(as.raw(c(0x61, 0x00, 0x62))), list())
  expect_identical(yamldec(as.raw(0x2e)), ".")
  expect_identical(yamldec(as.raw(c(0x2e, 0x2e))), "..")
  expect_identical(yamldec(as.raw(c(0xc3, 0xa9))), "\u00e9")
  expect_identical(yamldec(as.raw(c(0xdf, 0xbf))), "\u07ff")
  expect_identical(yamldec(as.raw(c(0xe0, 0xa0, 0x80))), "\u0800")
  expect_identical(yamldec(as.raw(c(0xed, 0x9f, 0xbf))), "\ud7ff")
  expect_identical(yamldec(as.raw(c(0xf0, 0x90, 0x80, 0x80))), "\U00010000")
})

test_that("YAML validates UTF-8 input", {
  invalid_utf8 <- list(
    as.raw(0x80),
    as.raw(0xc2),
    as.raw(c(0xc0, 0xaf)),
    as.raw(c(0xc2, 0x20)),
    as.raw(c(0xe0, 0x80, 0xaf)),
    as.raw(c(0xe2, 0x28, 0xa1)),
    as.raw(c(0xe2, 0x82)),
    as.raw(c(0xed, 0xa0, 0x80)),
    as.raw(c(0xf0, 0x28, 0x8c, 0xbc)),
    as.raw(c(0xf0, 0x80, 0x80, 0xaf)),
    as.raw(c(0xf0, 0x9f, 0x98)),
    as.raw(c(0xf4, 0x90, 0x80, 0x80)),
    as.raw(c(0xf5, 0x80, 0x80, 0x80)),
    as.raw(0xff)
  )
  for (invalid in invalid_utf8) {
    expect_identical(yamldec(invalid), list())
  }
  invalid_utf8_string <- rawToChar(as.raw(0xff))
  Encoding(invalid_utf8_string) <- "UTF-8"
  expect_identical(yamldec(invalid_utf8_string), list())
  expect_snapshot(yamlenc(invalid_utf8_string), error = TRUE)
})

test_that("YAML decodes flow collections and folded plain scalars", {
  expect_identical(yamldec('a: [1, 2]'), list(a = list(1, 2)))
  expect_identical(yamldec('a: {b: 1}'), list(a = list(b = 1)))
  expect_identical(
    yamldec('[one, {two: [2, 3], three: true}, null]'),
    list("one", list(two = list(2, 3), three = TRUE), NULL)
  )
  expect_identical(
    yamldec('{a: 1, b: [2, {c: "x,y"}],}'),
    list(a = 1, b = list(2, list(c = "x,y")))
  )
  expect_identical(yamldec('{a:, b: 2}'), list(a = NULL, b = 2))
  expect_identical(yamldec('- {a: 1, b: [2, 3]}'), list(list(a = 1, b = list(2, 3))))
  expect_identical(yamldec('a: [1, 2'), list())
  expect_identical(yamldec('a: {b: 1'), list())
  expect_identical(yamldec('a: [1,, 2]'), list())
  expect_identical(yamldec('a: [1, 2] trailing'), list())
  expect_identical(
    yamldec("desc: a long description that an emitter\n  wraps at eighty columns\nnext: true"),
    list(desc = "a long description that an emitter wraps at eighty columns", `next` = TRUE)
  )
  expect_identical(yamldec("top level\n  wraps\nand continues"), "top level wraps and continues")
  expect_identical(
    yamldec("a: one\n  two\n\n  three\n\n\n  four"),
    list(a = "one two\nthree\n\nfour")
  )
  expect_identical(yamldec("a: 1\n\t\nb: 2"), list(a = 1, b = 2))
  expect_identical(yamldec("a: one\n\t\n  two"), list(a = "one\ntwo"))
  expect_identical(yamldec("a: one\n  - two"), list(a = "one - two"))
  expect_identical(yamldec("a: one\n  \ttwo"), list(a = "one two"))
  expect_identical(yamldec("a: 1\n  2"), list(a = "1 2"))
  expect_identical(yamldec("a: one\n  two # end\nb: 2"), list(a = "one two", b = 2))
  expect_identical(yamldec("a: one\n  two\n..."), list(a = "one two"))
  expect_identical(yamldec("a: one\n  # end\n  two"), list())
  expect_identical(yamldec("a: one\n  b: two"), list())
  expect_identical(yamldec("a: one\n  b:"), list())
  expect_identical(yamldec("a: one\n  two\n---\nb: 3"), list())
  expect_identical(
    yamldec("note: \"a quoted string\n  on two lines\""),
    list(note = "a quoted string on two lines")
  )
  expect_identical(
    yamldec("note: 'a quoted string\n  on two lines'"),
    list(note = "a quoted string on two lines")
  )
  expect_identical(yamldec("a: \"one\n  two\n\n  three\""), list(a = "one two\nthree"))
  expect_identical(yamldec("a: \"one\n  # two\""), list(a = "one # two"))
  expect_identical(yamldec("a: \"one  \n  two\""), list(a = "one two"))
  expect_identical(yamldec("a: 'it''s\n  fine'"), list(a = "it's fine"))
  expect_identical(yamldec(paste0("a: \"one\\", "\n  two\"")), list(a = "onetwo"))
  expect_identical(yamldec(paste0("a: \"one \\", "\n  two\"")), list(a = "one two"))
  expect_identical(yamldec(paste0("a: \"one\\\\", "\n  two\"")), list(a = "one\\ two"))
  expect_identical(yamldec(paste0("a: \"one\\", "\t", "\n  two\"")), list(a = "one\t two"))
  expect_identical(yamldec(paste0("a: \"one\\", " ", "\n  two\"")), list(a = "one  two"))
  expect_identical(yamldec(paste0("a: \"one\n  ", "\\", "\n  two\"")), list(a = "one two"))
  expect_identical(yamldec("a: \"one\\x41\n  two\""), list(a = "oneA two"))
  expect_identical(yamldec("a: \"one\n  \ttwo\" # end\nb: 2"), list(a = "one two", b = 2))
  expect_identical(yamldec("- first\n  continued\n- second"), list("first continued", "second"))
  expect_identical(yamldec("- \"first\n  continued\"\n- second"), list("first continued", "second"))
  expect_identical(yamldec("--- first\ncontinued\n..."), "first continued")
  expect_identical(yamldec("\"one\ntwo\""), "one two")
  expect_identical(yamldec("a: \"one\ntwo\""), list())
  expect_identical(yamldec("a: \"one\n  two\" trailing"), list())
  expect_identical(yamldec("\"one\n  two\": value"), list())
  expect_identical(yamldec("a: \"one\n...\n  two\""), list())
  expect_identical(yamldec("a: \"one\n---\n  two\""), list())
  expect_identical(yamldec("a: \"one\"\n  two"), list())
  expect_identical(yamldec("args: [\n  one,\n  two ]"), list(args = list("one", "two")))
  expect_identical(yamldec("a: {b: 1,\n  c: [2,\n  3]}"), list(a = list(b = 1, c = list(2, 3))))
  expect_identical(yamldec("a: [one, # first\n  two]"), list(a = list("one", "two")))
  expect_identical(
    yamldec("a: [\"one\n  # two\", 'three\n  four']"),
    list(a = list("one # two", "three four"))
  )
  expect_identical(yamldec("a: [one\n\n  two]"), list(a = list("one\ntwo")))
  expect_identical(yamldec("[\none,\ntwo]"), list("one", "two"))
  expect_identical(yamldec("a: [\n  one\n]"), list())
  expect_identical(yamldec("a: [one,\ntwo]"), list())
  expect_identical(yamldec("a: [one,\n  two] trailing"), list())
  expect_identical(yamldec("a: [one]\n  two"), list())
  expect_identical(yamldec("a: [one\n...\n  two]"), list())
  expect_identical(yamldec("a: [one\n---\n  two]"), list())
  expect_identical(yamldec("a: {\"one\n  two\": 1}"), list())
  expect_identical(yamldec("{one\n  two: 1}"), list())
  expect_identical(yamldec("{one\n  two:}"), list())
  expect_identical(yamldec("{one\n  two:, b: 2}"), list())
  expect_identical(yamldec(paste0("a: [\"one\\", "\t", "\n  two\"]")), list(a = list("one\t two")))
  expect_identical(yamldec("a: [one,\n  \ttwo] # end\nb: 2"), list(a = list("one", "two"), b = 2))
  expect_identical(yamldec("- [first,\n  second]\n- third"), list(list("first", "second"), "third"))
  expect_identical(yamldec("a: [one,\n\n  two]"), list())
})

test_that("YAML decodes block scalars", {
  expect_identical(yamldec('a: |\n  text\n'), list(a = "text\n"))
  expect_identical(yamldec('a: >\n  folded\n  text\n'), list(a = "folded text\n"))
  expect_identical(yamldec('a: |-\n  text\n'), list(a = "text"))
  expect_identical(yamldec('a: |+\n  text\n\nb: 1'), list(a = "text\n\n", b = 1))
  expect_identical(yamldec('a: >-\n  folded\n  text\n\n  next'), list(a = "folded text\nnext"))
  expect_identical(yamldec('a: >+\n  text\n\n'), list(a = "text\n\n"))
  expect_identical(yamldec('a: |\n\n'), list(a = ""))
  expect_identical(yamldec('a: |2\n    indented\n'), list(a = "  indented\n"))
  expect_identical(
    yamldec('a: >\n  line\n    indented\n  next\n'),
    list(a = "line\n  indented\nnext\n")
  )
  expect_identical(yamldec('|\n  top\n  level\n'), "top\nlevel\n")
  expect_identical(yamldec('- |\n  text\n- >-\n  folded\n  text'), list("text\n", "folded text"))
  expect_identical(yamldec('a: |2\n text\n'), list())
})

test_that("YAML handles directives and document markers", {
  expect_identical(yamldec('a: &anchor value'), list())
  expect_identical(yamldec('a: *alias'), list())
  expect_identical(yamldec('a: !tag value'), list())
  expect_identical(yamldec("%YAML 1.2\n---\na: 1"), list(a = 1))
  expect_identical(yamldec("# before\n%YAML \t 1.2 # version\n# between\n---\na: 1"), list(a = 1))
  expect_null(yamldec("%YAML 1.2\n---"))
  expect_identical(yamldec('%YAML 1.2\na: 1'), list())
  expect_identical(yamldec("%YAML 1.1\n---\na: 1"), list())
  expect_identical(yamldec("%YAML 1.2\n%YAML 1.2\n---\na: 1"), list())
  expect_identical(yamldec("%YAML 1.2 extra\n---\na: 1"), list())
  expect_identical(yamldec(" %YAML 1.2\n---\na: 1"), list())
  expect_identical(yamldec("%TAG !e! tag:example.com,2000:app/\n---\na: 1"), list())
  expect_identical(yamldec('---\na: 1\n---\nb: 2'), list())
  expect_identical(yamldec('a: 1\n...'), list(a = 1))
  expect_identical(yamldec('a: 1\n... # end'), list(a = 1))
  expect_identical(yamldec('- a\n...   '), list("a"))
  expect_identical(yamldec('--- scalar\n...'), "scalar")
  expect_identical(yamldec('--- [1, {a: 2}]\n...'), list(1, list(a = 2)))
  expect_identical(yamldec('--- a: 1\nb: 2\n...'), list(a = 1, b = 2))
  expect_identical(yamldec('a: 1\n...\nb: 2'), list())
})

test_that("YAML rejects unsupported and malformed syntax", {
  expect_identical(yamldec('? a\n: b'), list())
  expect_identical(yamldec('a: 1\n  b: 2'), list())
  expect_identical(yamldec('a:\n  b: 1\n c: 2'), list())
  expect_identical(yamldec('a:\n\tb: 1'), list())
  expect_identical(yamldec('a: "unterminated'), list())
  expect_identical(yamldec("a: 'unterminated"), list())
  expect_identical(yamldec('a: "x" trailing'), list())
  expect_identical(yamldec('a: "bad\\uZZZZ"'), list())
  expect_identical(yamldec('a: "bad\\x0"'), list())
  expect_identical(yamldec('a: "bad\\U0001F600"'), list(a = "bad\U0001F600"))
  expect_identical(yamldec('a: "bad\\U00110000"'), list())
  expect_identical(yamldec('a: "bad\\U0000D800"'), list())
  expect_identical(yamldec('a: "bad\\0"'), list())
  expect_identical(yamldec('a: "bad\\x00"'), list())
  expect_identical(yamldec('a: "bad\\u0000"'), list())
  expect_identical(yamldec('a: "bad\\U00000000"'), list())
  expect_identical(yamldec('a: x: y'), list())
  expect_identical(yamldec('- - nested'), list(list("nested")))
  expect_identical(yamldec('- - one\n  - two\n- - three'), list(list("one", "two"), list("three")))
  expect_identical(yamldec('a: 1\ntrailing'), list())
})

test_that("YAML preserves numeric precision and Latin-1 strings", {
  expect_identical(yamldec(yamlenc(1 + 2^-52)), 1 + 2^-52)
  latin1 <- iconv("\u00e9", from = "UTF-8", to = "latin1")
  expect_true(validUTF8(yamlenc(latin1)))
  expect_identical(yamldec(yamlenc(latin1)), enc2utf8(latin1))
})

test_that("YAML enforces nesting limits", {
  make_nested_yaml <- function(d) {
    paste0(
      paste0(
        vapply(seq_len(d) - 1, function(i) paste0(strrep(" ", 2 * i), "a:\n"), character(1)),
        collapse = ""
      ),
      strrep(" ", 2 * d),
      "1"
    )
  }
  expect_type(yamldec(make_nested_yaml(512)), "list")
  expect_snapshot(yamldec(make_nested_yaml(513)), error = TRUE)
  make_nested_flow <- function(d) paste0(strrep("[", d), "1", strrep("]", d))
  expect_type(yamldec(make_nested_flow(512)), "list")
  expect_snapshot(yamldec(make_nested_flow(513)), error = TRUE)
  make_nested_multiline_flow <- function(d) paste0(strrep("[\n", d), "1", strrep("\n]", d))
  expect_type(yamldec(make_nested_multiline_flow(512)), "list")
  expect_snapshot(yamldec(make_nested_multiline_flow(513)), error = TRUE)
  deep_yaml <- 1
  for (i in seq_len(512)) {
    deep_yaml <- list(deep_yaml)
  }
  expect_type(yamlenc(deep_yaml), "character")
  deep_yaml <- list(deep_yaml)
  expect_snapshot(yamlenc(deep_yaml), error = TRUE)
})

test_that("YAML encodes missing values and Unicode edge cases", {
  expect_identical(yamlenc(c(1.5, NA)), '- 1.5\n- null\n')
  expect_identical(yamlenc(c(1L, NA)), '- 1\n- null\n')
  expect_identical(yamlenc(c(TRUE, NA, FALSE)), '- true\n- null\n- false\n')
  expect_identical(yamlenc(c("a", NA)), '- "a"\n- null\n')
  expect_identical(yamlenc(list(a = character(), b = list(integer()))), '"a": []\n"b":\n  - []\n')
  expect_identical(
    yamldec(yamlenc(list(a = character(), b = list(integer())))),
    list(a = list(), b = list(list()))
  )
  expect_identical(yamlenc("a\u007fb\u0085c￾d"), '"a\\u007fb\\u0085c\\ufffed"\n')
  expect_identical(yamldec(yamlenc("a\u007fb\u0085c￾d")), "a\u007fb\u0085c￾d")
})

test_that("YAML handles CR line endings and Unicode validation", {
  expect_identical(yamldec("\ufeffa: 1"), list(a = 1))
  expect_identical(yamldec("a: 1\rb: 2\r"), list(a = 1, b = 2))
  expect_identical(yamldec("a: |\r  text\r"), list(a = "text\n"))
  expect_identical(yamldec("a: |+\r  text\r\r"), list(a = "text\n\n"))
  expect_identical(yamldec("  ---\na: 1"), list())
  expect_identical(yamldec("[a]\n  ..."), list())
  expect_identical(yamldec("a: \u0085"), list(a = "\u0085"))
  expect_identical(yamldec(as.raw(c(0x61, 0x3a, 0x20, 0x07))), list())
  expect_identical(yamldec("a: \u007f"), list())
  expect_identical(yamldec("a: \u0080"), list())
  expect_identical(yamldec("a: \ufffe"), list())
  expect_identical(yamldec("a: x\ufeffy"), list())
  expect_identical(yamldec("a: \"\u007f\u0080\ufffe\ufeff\""), list(a = "\u007f\u0080\ufffe\ufeff"))
  expect_identical(yamldec("a: '\u0080'"), list())
  expect_identical(yamldec("[a[b]]"), list())
  expect_identical(yamldec(yamlenc("\u0007\u0080")), "\u0007\u0080")
  expect_identical(yamldec("a: it's fine # note\ndon't: 1"), list(a = "it's fine", `don't` = 1))
})

test_that("YAML handles ambiguous scalars and block chomping", {
  expect_identical(yamldec("- a\"b: c"), list(list(`a"b` = "c")))
  expect_identical(yamldec("[it's, 'a, b', \"c]\"]"), list("it's", "a, b", "c]"))
  expect_identical(yamldec('plain # see: docs'), "plain")
  expect_identical(yamldec("a: 1\nb #c: 2"), list())
  expect_identical(yamldec('{a:1, b, "c":2}'), list(`a:1` = NULL, b = NULL, c = 2))
  expect_identical(yamldec('{a:[1]}'), list())
  expect_identical(yamldec('[a, -]'), list())
  expect_identical(yamldec('a: - b'), list())
  expect_identical(yamldec('a: -'), list())
  expect_identical(yamldec('a: @b'), list())
  expect_identical(yamldec('? a: 1'), list())
  expect_identical(yamldec("-\ta: 1"), list())
  expect_identical(yamldec("-\t- a"), list())
  expect_identical(yamldec('a: |\n  text'), list(a = "text"))
  expect_identical(yamldec('a: >\n  text'), list(a = "text"))
  expect_identical(yamldec('a: |+\n  text'), list(a = "text"))
  expect_identical(yamldec('a: |+\n  text\n\n '), list(a = "text\n\n"))
  expect_identical(yamldec('a: |+\n  text\n '), list(a = "text\n"))
  expect_identical(yamldec("a: |\n  x\n  \ty\nb: 1"), list(a = "x\n\ty\n", b = 1))
  expect_identical(yamldec('a: |\n  x\n    \n  y\n'), list(a = "x\n  \ny\n"))
  expect_identical(yamldec('a: |+\n  x\n\n   \n'), list(a = "x\n\n \n"))
  expect_identical(yamldec('- |+\n\n'), list("\n"))
  expect_identical(yamldec('a: |\n    \n  x\n'), list())
  expect_identical(yamldec('a: >\n  one\n\n    two\n  three\n'), list(a = "one\n\n  two\nthree\n"))
  expect_identical(yamldec("a: >\n  one\n  \ttwo\n  three\n"), list(a = "one\n\ttwo\nthree\n"))
  expect_identical(
    yamldec('a: >-\n\n  one\n  two\n\n\n  three\n\n'),
    list(a = "\none two\n\nthree")
  )
})
