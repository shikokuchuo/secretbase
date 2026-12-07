// secretbase ------------------------------------------------------------------

#include "Rinternals.h"
#include "secret.h"

// minimal YAML parser ---------------------------------------------------------

#define YAML_MAX_DEPTH 512

typedef struct yaml_parser_s {
  const char *cur;
  const char *end;
  int err;
} yaml_parser;

typedef struct yaml_line_s {
  const char *start;
  const char *end;
  const char *next;
  int indent;
} yaml_line;

static inline int yaml_space(const char c) {
  return c == ' ' || c == '\t';
}

static const char *yaml_trim_end(const char *start, const char *end) {
  while (end > start && yaml_space(end[-1])) end--;
  return end;
}

static int yaml_peek_line(yaml_parser *p, yaml_line *line) {
  const char *cur = p->cur;
  while (cur < p->end) {
    const char *next = memchr(cur, '\n', (size_t) (p->end - cur));
    const char *end = next == NULL ? p->end : next;
    next = next == NULL ? p->end : next + 1;
    if (end > cur && end[-1] == '\r') end--;

    int indent = 0;
    const char *start = cur;
    while (start < end && *start == ' ') {
      start++;
      indent++;
    }
    if (start < end && *start == '\t') {
      p->err = 1;
      return 0;
    }
    if (start == end || *start == '#') {
      cur = next;
      continue;
    }

    line->start = start;
    line->end = end;
    line->next = next;
    line->indent = indent;
    return 1;
  }
  return 0;
}

static int yaml_count_siblings(yaml_parser *p, const int indent) {
  yaml_parser scan = *p;
  yaml_line line;
  int count = 0;
  while (yaml_peek_line(&scan, &line)) {
    if (line.indent < indent) break;
    if (line.indent == 0 && line.end - line.start >= 3 &&
        strncmp(line.start, "...", 3) == 0 &&
        (line.start + 3 == line.end || yaml_space(line.start[3]))) break;
    if (line.indent == indent) count++;
    scan.cur = line.next;
  }
  if (scan.err) p->err = 1;
  return count;
}

static const char *yaml_find_colon(const char *start, const char *end) {
  int single = 0, dbl = 0, escaped = 0;
  for (const char *s = start; s < end; s++) {
    if (dbl) {
      if (escaped) escaped = 0;
      else if (*s == '\\') escaped = 1;
      else if (*s == '"') dbl = 0;
    } else if (single) {
      if (*s == '\'' && s + 1 < end && s[1] == '\'') s++;
      else if (*s == '\'') single = 0;
    } else if (*s == '"') {
      dbl = 1;
    } else if (*s == '\'') {
      single = 1;
    } else if (*s == ':' && (s + 1 == end || yaml_space(s[1]))) {
      return s;
    }
  }
  return NULL;
}

static const char *yaml_scalar_end(const char *start, const char *end) {
  int single = 0, dbl = 0, escaped = 0;
  const char *out = end;
  for (const char *s = start; s < end; s++) {
    if (dbl) {
      if (escaped) escaped = 0;
      else if (*s == '\\') escaped = 1;
      else if (*s == '"') dbl = 0;
    } else if (single) {
      if (*s == '\'' && s + 1 < end && s[1] == '\'') s++;
      else if (*s == '\'') single = 0;
    } else if (*s == '"') {
      dbl = 1;
    } else if (*s == '\'') {
      single = 1;
    } else if (*s == '#' && (s == start || yaml_space(s[-1]))) {
      out = s;
      break;
    }
  }
  return yaml_trim_end(start, out);
}

static int yaml_hex_digit(const char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static int yaml_parse_hex4(const char *s, const char *end, unsigned int *cp) {
  if (end - s < 4) return 0;
  *cp = 0;
  for (int i = 0; i < 4; i++) {
    int d = yaml_hex_digit(s[i]);
    if (d < 0) return 0;
    *cp = (*cp << 4) | (unsigned int) d;
  }
  return 1;
}

static char *yaml_utf8_encode(char *d, const unsigned int cp) {
  if (cp < 0x80) {
    *d++ = (char) cp;
  } else if (cp < 0x800) {
    *d++ = (char) (0xC0 | (cp >> 6));
    *d++ = (char) (0x80 | (cp & 0x3F));
  } else if (cp < 0x10000) {
    *d++ = (char) (0xE0 | (cp >> 12));
    *d++ = (char) (0x80 | ((cp >> 6) & 0x3F));
    *d++ = (char) (0x80 | (cp & 0x3F));
  } else {
    *d++ = (char) (0xF0 | (cp >> 18));
    *d++ = (char) (0x80 | ((cp >> 12) & 0x3F));
    *d++ = (char) (0x80 | ((cp >> 6) & 0x3F));
    *d++ = (char) (0x80 | (cp & 0x3F));
  }
  return d;
}

static SEXP yaml_string(const char *start, const char *end) {
  return Rf_ScalarString(Rf_mkCharLenCE(start, (int) (end - start), CE_UTF8));
}

static SEXP yaml_double_quoted(const char *start, const char *end, int *err) {
  if (end - start < 2 || *start != '"') {
    *err = 1;
    return R_NilValue;
  }
  char *buf = R_alloc((size_t) (end - start), 1);
  char *d = buf;
  const char *s = start + 1;
  while (s < end) {
    if (*s == '"') {
      if (s + 1 != end) {
        *err = 1;
        return R_NilValue;
      }
      return Rf_ScalarString(Rf_mkCharLenCE(buf, (int) (d - buf), CE_UTF8));
    }
    unsigned char c = (unsigned char) *s++;
    if (c < 0x20) {
      *err = 1;
      return R_NilValue;
    }
    if (c != '\\') {
      *d++ = (char) c;
      continue;
    }
    if (s == end) {
      *err = 1;
      return R_NilValue;
    }
    switch (*s++) {
      case '"': *d++ = '"'; break;
      case '\\': *d++ = '\\'; break;
      case '/': *d++ = '/'; break;
      case 'b': *d++ = '\b'; break;
      case 'f': *d++ = '\f'; break;
      case 'n': *d++ = '\n'; break;
      case 'r': *d++ = '\r'; break;
      case 't': *d++ = '\t'; break;
      case 'u': {
        unsigned int cp;
        if (!yaml_parse_hex4(s, end, &cp)) {
          *err = 1;
          return R_NilValue;
        }
        s += 4;
        if (cp >= 0xD800 && cp <= 0xDBFF) {
          unsigned int low;
          if (end - s < 6 || s[0] != '\\' || s[1] != 'u' ||
              !yaml_parse_hex4(s + 2, end, &low) || low < 0xDC00 || low > 0xDFFF) {
            *err = 1;
            return R_NilValue;
          }
          cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
          s += 6;
        } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
          *err = 1;
          return R_NilValue;
        }
        d = yaml_utf8_encode(d, cp);
        break;
      }
      default:
        *err = 1;
        return R_NilValue;
    }
  }
  *err = 1;
  return R_NilValue;
}

static SEXP yaml_single_quoted(const char *start, const char *end, int *err) {
  if (end - start < 2 || *start != '\'') {
    *err = 1;
    return R_NilValue;
  }
  char *buf = R_alloc((size_t) (end - start), 1);
  char *d = buf;
  const char *s = start + 1;
  while (s < end) {
    if (*s == '\'') {
      if (s + 1 < end && s[1] == '\'') {
        *d++ = '\'';
        s += 2;
        continue;
      }
      if (s + 1 != end) {
        *err = 1;
        return R_NilValue;
      }
      return Rf_ScalarString(Rf_mkCharLenCE(buf, (int) (d - buf), CE_UTF8));
    }
    *d++ = *s++;
  }
  *err = 1;
  return R_NilValue;
}

static int yaml_number(const char *start, const char *end) {
  const char *s = start;
  if (s < end && (*s == '-' || *s == '+')) s++;
  int digits = 0;
  while (s < end && *s >= '0' && *s <= '9') {
    s++;
    digits = 1;
  }
  if (s < end && *s == '.') {
    s++;
    while (s < end && *s >= '0' && *s <= '9') {
      s++;
      digits = 1;
    }
  }
  if (!digits) return 0;
  if (s < end && (*s == 'e' || *s == 'E')) {
    s++;
    if (s < end && (*s == '-' || *s == '+')) s++;
    const char *exp = s;
    while (s < end && *s >= '0' && *s <= '9') s++;
    if (s == exp) return 0;
  }
  return s == end;
}

static int yaml_unsupported(const char *start, const char *end) {
  if (start == end) return 0;
  switch (*start) {
    case '|': case '>': case '&': case '*': case '!': case '%':
      return 1;
    default:
      return (end - start == 3 && strncmp(start, "---", 3) == 0) ||
        (end - start == 3 && strncmp(start, "...", 3) == 0);
  }
}

typedef struct yaml_inline_s {
  const char *cur;
  const char *end;
  int err;
} yaml_inline;

static SEXP yaml_parse_scalar(const char *, const char *, int, int *);
static SEXP yaml_parse_key(const char *, const char *, int *);

static void yaml_inline_ws(yaml_inline *p) {
  while (p->cur < p->end && yaml_space(*p->cur)) p->cur++;
}

static int yaml_flow_count(const char *start, const char *end, const char close) {
  while (start < end && yaml_space(*start)) start++;
  if (start < end && *start == close) return 0;
  int count = 1, depth = 0, single = 0, dbl = 0, escaped = 0;
  for (const char *s = start; s < end; s++) {
    if (dbl) {
      if (escaped) escaped = 0;
      else if (*s == '\\') escaped = 1;
      else if (*s == '"') dbl = 0;
    } else if (single) {
      if (*s == '\'' && s + 1 < end && s[1] == '\'') s++;
      else if (*s == '\'') single = 0;
    } else if (*s == '"') {
      dbl = 1;
    } else if (*s == '\'') {
      single = 1;
    } else if (*s == '[' || *s == '{') {
      depth++;
    } else if (*s == ']' || *s == '}') {
      if (depth == 0) break;
      depth--;
    } else if (*s == ',' && depth == 0) {
      const char *next = s + 1;
      while (next < end && yaml_space(*next)) next++;
      if (next == end || *next != close) count++;
    }
  }
  return count;
}

static SEXP yaml_inline_value(yaml_inline *, int);

static SEXP yaml_flow_array(yaml_inline *p, const int depth) {
  if (depth > YAML_MAX_DEPTH)
    Rf_error("YAML nesting too deep (maximum depth: %d)", YAML_MAX_DEPTH);
  p->cur++;
  int count = yaml_flow_count(p->cur, p->end, ']');
  SEXP out;
  PROTECT(out = Rf_allocVector(VECSXP, count));
  for (int i = 0; i < count; i++) {
    SEXP val = yaml_inline_value(p, depth);
    if (p->err) {
      UNPROTECT(1);
      return R_NilValue;
    }
    SET_VECTOR_ELT(out, i, val);
    yaml_inline_ws(p);
    if (p->cur < p->end && *p->cur == ',') {
      p->cur++;
    } else if (i + 1 < count) {
      p->err = 1;
    }
  }
  yaml_inline_ws(p);
  if (p->cur == p->end || *p->cur != ']') p->err = 1;
  else p->cur++;
  if (p->err) {
    UNPROTECT(1);
    return R_NilValue;
  }
  UNPROTECT(1);
  return out;
}

static const char *yaml_flow_colon(const char *start, const char *end) {
  int single = 0, dbl = 0, escaped = 0;
  for (const char *s = start; s < end; s++) {
    if (dbl) {
      if (escaped) escaped = 0;
      else if (*s == '\\') escaped = 1;
      else if (*s == '"') dbl = 0;
    } else if (single) {
      if (*s == '\'' && s + 1 < end && s[1] == '\'') s++;
      else if (*s == '\'') single = 0;
    } else if (*s == '"') {
      dbl = 1;
    } else if (*s == '\'') {
      single = 1;
    } else if (*s == ':') {
      return s;
    } else if (*s == ',' || *s == '}') {
      break;
    }
  }
  return NULL;
}

static SEXP yaml_flow_mapping(yaml_inline *p, const int depth) {
  if (depth > YAML_MAX_DEPTH)
    Rf_error("YAML nesting too deep (maximum depth: %d)", YAML_MAX_DEPTH);
  p->cur++;
  int count = yaml_flow_count(p->cur, p->end, '}');
  SEXP out, names;
  PROTECT(out = Rf_allocVector(VECSXP, count));
  PROTECT(names = Rf_allocVector(STRSXP, count));
  Rf_namesgets(out, names);
  for (int i = 0; i < count; i++) {
    yaml_inline_ws(p);
    const char *colon = yaml_flow_colon(p->cur, p->end);
    if (colon == NULL) {
      p->err = 1;
      UNPROTECT(2);
      return R_NilValue;
    }
    SEXP key = yaml_parse_key(p->cur, colon, &p->err);
    if (p->err) {
      UNPROTECT(2);
      return R_NilValue;
    }
    SET_STRING_ELT(names, i, STRING_ELT(key, 0));
    p->cur = colon + 1;
    yaml_inline_ws(p);
    SEXP val = p->cur < p->end && *p->cur != ',' && *p->cur != '}' ?
      yaml_inline_value(p, depth) : R_NilValue;
    if (p->err) {
      UNPROTECT(2);
      return R_NilValue;
    }
    SET_VECTOR_ELT(out, i, val);
    yaml_inline_ws(p);
    if (p->cur < p->end && *p->cur == ',') {
      p->cur++;
    } else if (i + 1 < count) {
      p->err = 1;
    }
  }
  yaml_inline_ws(p);
  if (p->cur == p->end || *p->cur != '}') p->err = 1;
  else p->cur++;
  if (p->err) {
    UNPROTECT(2);
    return R_NilValue;
  }
  UNPROTECT(2);
  return out;
}

static SEXP yaml_inline_value(yaml_inline *p, const int depth) {
  yaml_inline_ws(p);
  if (p->cur == p->end) {
    p->err = 1;
    return R_NilValue;
  }
  if (*p->cur == '[') return yaml_flow_array(p, depth + 1);
  if (*p->cur == '{') return yaml_flow_mapping(p, depth + 1);

  const char *start = p->cur;
  int single = 0, dbl = 0, escaped = 0;
  while (p->cur < p->end) {
    char c = *p->cur;
    if (dbl) {
      if (escaped) escaped = 0;
      else if (c == '\\') escaped = 1;
      else if (c == '"') dbl = 0;
    } else if (single) {
      if (c == '\'' && p->cur + 1 < p->end && p->cur[1] == '\'') p->cur++;
      else if (c == '\'') single = 0;
    } else if (c == '"') {
      dbl = 1;
    } else if (c == '\'') {
      single = 1;
    } else if (c == ',' || c == ']' || c == '}') {
      break;
    }
    p->cur++;
  }
  const char *end = yaml_trim_end(start, p->cur);
  if (start == end) {
    p->err = 1;
    return R_NilValue;
  }
  return yaml_parse_scalar(start, end, depth, &p->err);
}

static int yaml_core_integer(const char *start, const char *end, double *out) {
  if (end - start < 3 || *start != '0' || (start[1] != 'x' && start[1] != 'o'))
    return 0;
  int base = start[1] == 'x' ? 16 : 8;
  const char *s = start + 2;
  double val = 0;
  while (s < end) {
    int digit = yaml_hex_digit(*s++);
    if (digit < 0 || digit >= base) return 0;
    val = val * base + digit;
  }
  *out = val;
  return 1;
}

static SEXP yaml_parse_scalar(const char *start, const char *end, const int depth,
                              int *err) {
  while (start < end && yaml_space(*start)) start++;
  end = yaml_trim_end(start, end);
  if (start == end) return R_NilValue;
  if (*start == '[' || *start == '{') {
    yaml_inline p = {start, end, 0};
    SEXP out = *start == '[' ? yaml_flow_array(&p, depth) : yaml_flow_mapping(&p, depth);
    yaml_inline_ws(&p);
    if (p.cur != p.end) p.err = 1;
    if (p.err) *err = 1;
    return p.err ? R_NilValue : out;
  }
  if (*start == '"') return yaml_double_quoted(start, end, err);
  if (*start == '\'') return yaml_single_quoted(start, end, err);
  if (yaml_unsupported(start, end) || yaml_find_colon(start, end) != NULL) {
    *err = 1;
    return R_NilValue;
  }
  size_t len = (size_t) (end - start);
  if ((len == 4 && strncmp(start, "true", 4) == 0) ||
      (len == 4 && strncmp(start, "True", 4) == 0) ||
      (len == 4 && strncmp(start, "TRUE", 4) == 0)) return Rf_ScalarLogical(1);
  if ((len == 5 && strncmp(start, "false", 5) == 0) ||
      (len == 5 && strncmp(start, "False", 5) == 0) ||
      (len == 5 && strncmp(start, "FALSE", 5) == 0)) return Rf_ScalarLogical(0);
  if ((len == 4 && (strncmp(start, "null", 4) == 0 || strncmp(start, "Null", 4) == 0 ||
                    strncmp(start, "NULL", 4) == 0)) ||
      (len == 1 && *start == '~')) return R_NilValue;
  const char *number = start;
  int neg = 0;
  if (number < end && (*number == '-' || *number == '+')) {
    neg = *number == '-';
    number++;
  }
  if (end - number == 4 && *number == '.' &&
      (strncmp(number, ".inf", 4) == 0 || strncmp(number, ".Inf", 4) == 0 ||
       strncmp(number, ".INF", 4) == 0)) return Rf_ScalarReal(neg ? R_NegInf : R_PosInf);
  if (len == 4 && (strncmp(start, ".nan", 4) == 0 || strncmp(start, ".NaN", 4) == 0 ||
                   strncmp(start, ".NAN", 4) == 0)) return Rf_ScalarReal(R_NaN);
  double val;
  if (yaml_core_integer(start, end, &val)) return Rf_ScalarReal(val);
  if (yaml_number(start, end)) {
    char *buf = R_alloc(len + 1, 1);
    memcpy(buf, start, len);
    buf[len] = '\0';
    return Rf_ScalarReal(strtod(buf, NULL));
  }
  return yaml_string(start, end);
}

static SEXP yaml_parse_key(const char *start, const char *end, int *err) {
  while (start < end && yaml_space(*start)) start++;
  end = yaml_trim_end(start, end);
  if (start == end || yaml_unsupported(start, end)) {
    *err = 1;
    return R_NilValue;
  }
  if (*start == '"') return yaml_double_quoted(start, end, err);
  if (*start == '\'') return yaml_single_quoted(start, end, err);
  return yaml_string(start, end);
}

static SEXP yaml_parse_block(yaml_parser *, int);

static SEXP yaml_parse_block_scalar(yaml_parser *p, const int parent_indent,
                                    const char *header, const char *header_end) {
  int folded = *header == '>', chomp = 0, explicit_indent = 0;
  const char *s = header + 1;
  while (s < header_end) {
    if (*s == '+' || *s == '-') {
      if (chomp) p->err = 1;
      chomp = *s++ == '+' ? 1 : -1;
    } else if (*s >= '1' && *s <= '9') {
      if (explicit_indent) p->err = 1;
      explicit_indent = *s++ - '0';
    } else {
      p->err = 1;
      break;
    }
  }
  if (p->err) return R_NilValue;
  int content_indent = explicit_indent ? parent_indent + explicit_indent : parent_indent + 1;

  const char *scan = p->cur;
  while (scan < p->end) {
    const char *next = memchr(scan, '\n', (size_t) (p->end - scan));
    const char *line_end = next == NULL ? p->end : next;
    next = next == NULL ? p->end : next + 1;
    if (line_end > scan && line_end[-1] == '\r') line_end--;
    int indent = 0;
    while (scan + indent < line_end && scan[indent] == ' ') indent++;
    if (scan + indent == line_end) {
      scan = next;
      continue;
    }
    if (indent <= parent_indent) break;
    if (!explicit_indent) content_indent = indent;
    if (indent < content_indent) p->err = 1;
    break;
  }
  if (p->err) return R_NilValue;

  char *buf = R_alloc((size_t) (p->end - p->cur) + 2, 1);
  char *d = buf;
  int have = 0, previous_blank = 0, previous_more = 0, final_break = 0;
  int nonblank = 0, trailing_breaks = 0;
  scan = p->cur;
  while (scan < p->end) {
    const char *line_start = scan;
    const char *next = memchr(scan, '\n', (size_t) (p->end - scan));
    const char *line_end = next == NULL ? p->end : next;
    int line_break = next != NULL;
    next = next == NULL ? p->end : next + 1;
    if (line_end > scan && line_end[-1] == '\r') line_end--;
    int indent = 0;
    while (scan + indent < line_end && scan[indent] == ' ') indent++;
    int blank = scan + indent == line_end;
    if (!blank && indent < content_indent) {
      if (indent > parent_indent) p->err = 1;
      break;
    }
    int more = !blank && indent > content_indent;
    const char *content = blank ? line_end : line_start + content_indent;
    if (have) {
      if (!folded || previous_more || more || previous_blank) {
        *d++ = '\n';
      } else if (!blank) {
        *d++ = ' ';
      }
    }
    memcpy(d, content, (size_t) (line_end - content));
    d += line_end - content;
    have = 1;
    if (blank) {
      if (line_break) trailing_breaks++;
    } else {
      nonblank = 1;
      trailing_breaks = line_break;
    }
    previous_blank = blank;
    previous_more = more;
    final_break = line_break;
    scan = next;
  }
  p->cur = scan;
  if (p->err) return R_NilValue;
  if (have && final_break) *d++ = '\n';
  if (chomp <= 0) {
    while (d > buf && d[-1] == '\n') d--;
    if (chomp == 0 && nonblank && final_break) *d++ = '\n';
  } else if (folded) {
    int kept = 0;
    while (d - kept > buf && d[-kept - 1] == '\n') kept++;
    while (kept < trailing_breaks) {
      *d++ = '\n';
      kept++;
    }
  }
  return Rf_ScalarString(Rf_mkCharLenCE(buf, (int) (d - buf), CE_UTF8));
}

static SEXP yaml_parse_mapping(yaml_parser *p, const int indent, const int depth,
                               const yaml_line *compact) {
  if (depth > YAML_MAX_DEPTH)
    Rf_error("YAML nesting too deep (maximum depth: %d)", YAML_MAX_DEPTH);
  if (compact != NULL) p->cur = compact->next;
  int count = yaml_count_siblings(p, indent) + (compact != NULL);
  if (p->err || count == 0) {
    p->err = 1;
    return R_NilValue;
  }

  SEXP out, names;
  PROTECT(out = Rf_allocVector(VECSXP, count));
  PROTECT(names = Rf_allocVector(STRSXP, count));
  Rf_namesgets(out, names);

  for (int i = 0; i < count; i++) {
    yaml_line line;
    if (i == 0 && compact != NULL) {
      line = *compact;
    } else {
      if (!yaml_peek_line(p, &line) || line.indent != indent) {
        p->err = 1;
        UNPROTECT(2);
        return R_NilValue;
      }
      p->cur = line.next;
    }

    const char *colon = yaml_find_colon(line.start, line.end);
    if (colon == NULL) {
      p->err = 1;
      UNPROTECT(2);
      return R_NilValue;
    }
    SEXP key = yaml_parse_key(line.start, colon, &p->err);
    if (p->err) {
      UNPROTECT(2);
      return R_NilValue;
    }
    SET_STRING_ELT(names, i, STRING_ELT(key, 0));

    const char *value = colon + 1;
    while (value < line.end && yaml_space(*value)) value++;
    const char *value_end = yaml_scalar_end(value, line.end);
    SEXP val;
    if (value == value_end) {
      yaml_line child;
      if (yaml_peek_line(p, &child) && child.indent > indent) {
        val = yaml_parse_block(p, depth + 1);
      } else {
        val = R_NilValue;
      }
    } else if (*value == '|' || *value == '>') {
      val = yaml_parse_block_scalar(p, indent, value, value_end);
    } else {
      val = yaml_parse_scalar(value, value_end, depth, &p->err);
      yaml_line child;
      if (!p->err && yaml_peek_line(p, &child) && child.indent > indent) p->err = 1;
    }
    if (p->err) {
      UNPROTECT(2);
      return R_NilValue;
    }
    SET_VECTOR_ELT(out, i, val);
  }
  UNPROTECT(2);
  return out;
}

static SEXP yaml_parse_sequence(yaml_parser *p, const int indent, const int depth,
                                const yaml_line *compact) {
  if (depth > YAML_MAX_DEPTH)
    Rf_error("YAML nesting too deep (maximum depth: %d)", YAML_MAX_DEPTH);
  if (compact != NULL) p->cur = compact->next;
  int count = yaml_count_siblings(p, indent) + (compact != NULL);
  if (p->err || count == 0) {
    p->err = 1;
    return R_NilValue;
  }
  SEXP out;
  PROTECT(out = Rf_allocVector(VECSXP, count));

  for (int i = 0; i < count; i++) {
    yaml_line line;
    if (i == 0 && compact != NULL) {
      line = *compact;
    } else {
      if (!yaml_peek_line(p, &line) || line.indent != indent || *line.start != '-' ||
          (line.start + 1 < line.end && !yaml_space(line.start[1]))) {
        p->err = 1;
        UNPROTECT(1);
        return R_NilValue;
      }
      p->cur = line.next;
    }
    const char *value = line.start + 1;
    while (value < line.end && yaml_space(*value)) value++;
    const char *value_end = yaml_scalar_end(value, line.end);
    const char *colon = value != value_end && *value != '[' && *value != '{' ?
      yaml_find_colon(value, value_end) : NULL;
    SEXP val;
    if (colon != NULL) {
      yaml_line compact = line;
      compact.start = value;
      compact.end = value_end;
      compact.indent += (int) (value - line.start);
      val = yaml_parse_mapping(p, compact.indent, depth + 1, &compact);
    } else {
      if (value == value_end) {
        yaml_line child;
        if (yaml_peek_line(p, &child) && child.indent > indent) {
          val = yaml_parse_block(p, depth + 1);
        } else {
          val = R_NilValue;
        }
      } else if (*value == '-' && (value + 1 == value_end || yaml_space(value[1]))) {
        yaml_line nested = line;
        nested.start = value;
        nested.end = value_end;
        nested.indent += (int) (value - line.start);
        val = yaml_parse_sequence(p, nested.indent, depth + 1, &nested);
      } else if (*value == '|' || *value == '>') {
        val = yaml_parse_block_scalar(p, indent, value, value_end);
      } else {
        val = yaml_parse_scalar(value, value_end, depth, &p->err);
        yaml_line child;
        if (!p->err && yaml_peek_line(p, &child) && child.indent > indent) p->err = 1;
      }
    }
    if (p->err) {
      UNPROTECT(1);
      return R_NilValue;
    }
    SET_VECTOR_ELT(out, i, val);
  }
  UNPROTECT(1);
  return out;
}

static SEXP yaml_parse_block(yaml_parser *p, const int depth) {
  yaml_line line;
  if (!yaml_peek_line(p, &line)) {
    p->err = 1;
    return R_NilValue;
  }
  if (*line.start == '-' && (line.start + 1 == line.end || yaml_space(line.start[1])))
    return yaml_parse_sequence(p, line.indent, depth, NULL);
  if (*line.start != '[' && *line.start != '{' &&
      yaml_find_colon(line.start, line.end) != NULL)
    return yaml_parse_mapping(p, line.indent, depth, NULL);

  p->cur = line.next;
  const char *end = yaml_scalar_end(line.start, line.end);
  if (*line.start == '|' || *line.start == '>')
    return yaml_parse_block_scalar(p, line.indent, line.start, end);
  return yaml_parse_scalar(line.start, end, depth, &p->err);
}

// minimal YAML encoder --------------------------------------------------------

static void yaml_encode_indent(nano_buf *buf, const int indent) {
  for (int i = 0; i < indent; i++) nano_buf_char(buf, ' ');
}

static void yaml_encode_string(nano_buf *buf, const char *s) {
  nano_buf_char(buf, '"');
  while (*s) {
    switch (*s) {
      case '"': nano_buf_str(buf, "\\\"", 2); break;
      case '\\': nano_buf_str(buf, "\\\\", 2); break;
      case '\n': nano_buf_str(buf, "\\n", 2); break;
      case '\r': nano_buf_str(buf, "\\r", 2); break;
      case '\t': nano_buf_str(buf, "\\t", 2); break;
      case '\b': nano_buf_str(buf, "\\b", 2); break;
      case '\f': nano_buf_str(buf, "\\f", 2); break;
      default:
        if ((unsigned char) *s < 0x20) {
          char esc[7];
          snprintf(esc, sizeof(esc), "\\u%04x", (unsigned char) *s);
          nano_buf_str(buf, esc, 6);
        } else {
          nano_buf_char(buf, *s);
        }
    }
    s++;
  }
  nano_buf_char(buf, '"');
}

static int yaml_container(SEXP x) {
  if (TYPEOF(x) == VECSXP) {
    if (XLENGTH(x) == 0) return 0;
    return Rf_getAttrib(x, R_NamesSymbol) == R_NilValue ? 1 : 2;
  }
  switch (TYPEOF(x)) {
    case LGLSXP: case INTSXP: case REALSXP: case STRSXP:
      return XLENGTH(x) == 1 ? 0 : 1;
    default:
      return 0;
  }
}

static void yaml_encode_value(nano_buf *, SEXP, int);

static void yaml_encode_sequence(nano_buf *buf, SEXP x, const int indent) {
  R_xlen_t n = XLENGTH(x);
  for (R_xlen_t i = 0; i < n; i++) {
    if (i > 0) nano_buf_char(buf, '\n');
    yaml_encode_indent(buf, indent);
    nano_buf_char(buf, '-');
    SEXP val;
    switch (TYPEOF(x)) {
      case LGLSXP: case INTSXP: case REALSXP: case STRSXP:
        val = Rf_allocVector(TYPEOF(x), 1);
        switch (TYPEOF(x)) {
          case LGLSXP: LOGICAL(val)[0] = LOGICAL(x)[i]; break;
          case INTSXP: INTEGER(val)[0] = INTEGER(x)[i]; break;
          case REALSXP: REAL(val)[0] = REAL(x)[i]; break;
          case STRSXP: SET_STRING_ELT(val, 0, STRING_ELT(x, i)); break;
        }
        break;
      default:
        val = VECTOR_ELT(x, i);
    }
    if (yaml_container(val)) {
      nano_buf_char(buf, '\n');
      yaml_encode_value(buf, val, indent + 2);
    } else {
      nano_buf_char(buf, ' ');
      yaml_encode_value(buf, val, indent + 2);
    }
  }
}

static void yaml_encode_mapping(nano_buf *buf, SEXP x, const int indent) {
  R_xlen_t n = XLENGTH(x);
  SEXP names = Rf_getAttrib(x, R_NamesSymbol);
  for (R_xlen_t i = 0; i < n; i++) {
    if (i > 0) nano_buf_char(buf, '\n');
    yaml_encode_indent(buf, indent);
    yaml_encode_string(buf, Rf_translateCharUTF8(STRING_ELT(names, i)));
    nano_buf_char(buf, ':');
    SEXP val = VECTOR_ELT(x, i);
    if (yaml_container(val)) {
      nano_buf_char(buf, '\n');
      yaml_encode_value(buf, val, indent + 2);
    } else {
      nano_buf_char(buf, ' ');
      yaml_encode_value(buf, val, indent + 2);
    }
  }
}

static void yaml_encode_scalar(nano_buf *buf, SEXP x) {
  char tmp[32];
  int len;
  switch (TYPEOF(x)) {
    case NILSXP:
      nano_buf_str(buf, "null", 4);
      break;
    case LGLSXP: {
      int val = SB_LOGICAL(x);
      nano_buf_str(buf, val == NA_LOGICAL ? "null" : val ? "true" : "false",
                   val == NA_LOGICAL ? 4 : val ? 4 : 5);
      break;
    }
    case INTSXP:
      if (INTEGER(x)[0] == NA_INTEGER) {
        nano_buf_str(buf, "null", 4);
      } else {
        len = snprintf(tmp, sizeof(tmp), "%d", INTEGER(x)[0]);
        nano_buf_str(buf, tmp, (size_t) len);
      }
      break;
    case REALSXP:
      if (ISNA(REAL(x)[0])) {
        nano_buf_str(buf, "null", 4);
      } else if (ISNAN(REAL(x)[0])) {
        nano_buf_str(buf, ".nan", 4);
      } else if (!R_FINITE(REAL(x)[0])) {
        nano_buf_str(buf, REAL(x)[0] < 0 ? "-.inf" : ".inf", REAL(x)[0] < 0 ? 5 : 4);
      } else {
        len = snprintf(tmp, sizeof(tmp), "%.17g", REAL(x)[0]);
        nano_buf_str(buf, tmp, (size_t) len);
      }
      break;
    case STRSXP:
      if (XLENGTH(x) == 0) {
        nano_buf_str(buf, "[]", 2);
      } else if (STRING_ELT(x, 0) == NA_STRING) {
        nano_buf_str(buf, "null", 4);
      } else {
        yaml_encode_string(buf, Rf_translateCharUTF8(STRING_ELT(x, 0)));
      }
      break;
    case VECSXP:
      if (Rf_getAttrib(x, R_NamesSymbol) == R_NilValue) {
        nano_buf_str(buf, "[]", 2);
      } else {
        nano_buf_str(buf, "{}", 2);
      }
      break;
    default:
      nano_buf_str(buf, "null", 4);
  }
}

static void yaml_encode_value(nano_buf *buf, SEXP x, const int indent) {
  int kind = yaml_container(x);
  if (kind && indent / 2 + 1 > YAML_MAX_DEPTH) {
    if (buf->len) free(buf->buf);
    Rf_error("YAML nesting too deep (maximum depth: %d)", YAML_MAX_DEPTH);
  }
  switch (kind) {
    case 1:
      if (XLENGTH(x) == 0) {
        nano_buf_str(buf, "[]", 2);
      } else {
        yaml_encode_sequence(buf, x, indent);
      }
      break;
    case 2:
      yaml_encode_mapping(buf, x, indent);
      break;
    default:
      yaml_encode_scalar(buf, x);
  }
}

// secretbase - exported functions ---------------------------------------------

SEXP secretbase_yamlenc(SEXP x) {
  nano_buf buf;
  NANO_ALLOC(&buf, SB_INIT_BUFSIZE);
  yaml_encode_value(&buf, x, 0);
  nano_buf_char(&buf, '\n');

  SEXP out;
  PROTECT(out = Rf_allocVector(STRSXP, 1));
  SET_STRING_ELT(out, 0, Rf_mkCharLenCE((char *) buf.buf, (int) buf.cur, CE_UTF8));
  NANO_FREE(buf);
  UNPROTECT(1);
  return out;
}

SEXP secretbase_yamldec(SEXP x) {
  yaml_parser p;
  p.err = 0;
  switch (TYPEOF(x)) {
    case RAWSXP:
      p.cur = (const char *) DATAPTR_RO(x);
      p.end = p.cur + XLENGTH(x);
      break;
    case STRSXP: {
      if (XLENGTH(x) != 1 || STRING_ELT(x, 0) == NA_STRING)
        return Rf_allocVector(VECSXP, 0);
      SEXP s = STRING_ELT(x, 0);
      p.cur = Rf_translateCharUTF8(s);
      p.end = p.cur + strlen(p.cur);
      break;
    }
    default:
      return Rf_allocVector(VECSXP, 0);
  }
  if (memchr(p.cur, '\0', (size_t) (p.end - p.cur)) != NULL)
    return Rf_allocVector(VECSXP, 0);

  yaml_line line;
  SEXP out = NULL;
  if (yaml_peek_line(&p, &line) && line.end - line.start >= 3 &&
      strncmp(line.start, "---", 3) == 0 &&
      (line.start + 3 == line.end || yaml_space(line.start[3]))) {
    const char *value = line.start + 3;
    while (value < line.end && yaml_space(*value)) value++;
    const char *value_end = yaml_scalar_end(value, line.end);
    p.cur = line.next;
    if (value != value_end) {
      yaml_line compact = line;
      compact.start = value;
      compact.end = value_end;
      const char *colon = (*value == '[' || *value == '{') ? NULL :
        yaml_find_colon(value, value_end);
      if (colon != NULL) {
        out = yaml_parse_mapping(&p, line.indent, 1, &compact);
      } else if (*value == '-' && (value + 1 == value_end || yaml_space(value[1]))) {
        out = yaml_parse_sequence(&p, line.indent, 1, &compact);
      } else if (*value == '|' || *value == '>') {
        out = yaml_parse_block_scalar(&p, line.indent, value, value_end);
      } else {
        out = yaml_parse_scalar(value, value_end, 1, &p.err);
      }
    }
  }
  if (p.err) return Rf_allocVector(VECSXP, 0);

  if (out == NULL) {
    if (yaml_peek_line(&p, &line)) out = yaml_parse_block(&p, 1);
    else out = Rf_allocVector(VECSXP, 0);
  }
  if (!p.err && yaml_peek_line(&p, &line)) {
    const char *end = yaml_scalar_end(line.start, line.end);
    if (end - line.start == 3 && strncmp(line.start, "...", 3) == 0) p.cur = line.next;
    else p.err = 1;
  }
  if (!p.err && yaml_peek_line(&p, &line)) p.err = 1;
  if (p.err) return Rf_allocVector(VECSXP, 0);
  return out;
}
