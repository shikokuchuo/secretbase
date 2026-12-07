test_that("JSON and YAML numbers do not depend on LC_NUMERIC", {
  lc_numeric <- Sys.getlocale("LC_NUMERIC")
  on.exit(invisible(suppressWarnings(Sys.setlocale("LC_NUMERIC", lc_numeric))), add = TRUE)
  skip_if(
    !nzchar(suppressWarnings(Sys.setlocale("LC_NUMERIC", "de_DE.UTF-8"))),
    "German locale is unavailable"
  )
  expect_identical(jsondec('{"a": 1.5}'), list(a = 1.5))
  expect_identical(jsonenc(1.5), "1.5")
  expect_identical(yamldec("a: 1.5"), list(a = 1.5))
  expect_identical(yamlenc(1.5), "1.5\n")
})
