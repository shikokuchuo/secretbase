hash_file <- function(hash_func, file, string) {
  on.exit(unlink(file))
  cat(string, file = file)
  hash_func(file = file)
}

normalize_home <- function(lines) {
  gsub(path.expand("~"), "<home>", lines, fixed = TRUE)
}
