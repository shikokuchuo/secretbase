// secretbase ------------------------------------------------------------------

#include <limits.h>
#include <locale.h>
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

static const char *yaml_raw_line(const char *s, const char *end, const char **line_end) {
  const char *next = s;
  while (next < end && *next != '\n' && *next != '\r') next++;
  *line_end = next;
  if (next < end) {
    if (*next == '\r' && next + 1 < end && next[1] == '\n') next++;
    next++;
  }
  return next;
}

static int yaml_next_line(yaml_parser *p, yaml_line *line, const int lax) {
  const char *cur = p->cur;
  while (cur < p->end) {
    const char *end;
    const char *next = yaml_raw_line(cur, p->end, &end);

    int indent = 0;
    const char *start = cur;
    while (start < end && *start == ' ') {
      start++;
      indent++;
    }
    const char *blank = start;
    while (blank < end && yaml_space(*blank)) blank++;
    if (blank == end || *blank == '#') {
      cur = next;
      continue;
    }
    if (!lax && start < end && *start == '\t') {
      p->err = 1;
      return 0;
    }

    line->start = start;
    line->end = end;
    line->next = next;
    line->indent = indent;
    return 1;
  }
  return 0;
}

static int yaml_peek_line(yaml_parser *p, yaml_line *line) {
  return yaml_next_line(p, line, 0);
}

static int yaml_sequence_entry(const yaml_line *line) {
  return *line->start == '-' &&
    (line->start + 1 == line->end || yaml_space(line->start[1]));
}

static R_xlen_t yaml_count_siblings(yaml_parser *p, const int indent, const int sequence) {
  yaml_parser scan = *p;
  yaml_line line;
  R_xlen_t count = 0;
  while (yaml_next_line(&scan, &line, 1)) {
    if (line.indent < indent) break;
    if (line.indent == 0 && line.end - line.start >= 3 &&
        strncmp(line.start, "...", 3) == 0 &&
        (line.start + 3 == line.end || yaml_space(line.start[3]))) break;
    if (line.indent == indent) {
      const int entry = yaml_sequence_entry(&line);
      if (sequence && !entry) break;
      if (sequence || !entry) count++;
    }
    scan.cur = line.next;
  }
  return count;
}

static const char *yaml_skip_quoted(const char *s, const char *end) {
  const char quote = *s++;
  while (s < end) {
    if (*s == quote) {
      if (quote == '\'' && s + 1 < end && s[1] == '\'') {
        s += 2;
        continue;
      }
      return s + 1;
    }
    if (quote == '"' && *s == '\\' && s + 1 < end) s++;
    s++;
  }
  return NULL;
}

static const char *yaml_flow_scan(const char *s, const char *end, const int entry) {
  size_t depth = 0;
  int token = 1, quoted = 0;
  while (s < end) {
    const char c = *s;
    if (token && (c == '"' || c == '\'')) {
      s = yaml_skip_quoted(s, end);
      if (s == NULL) return end;
      token = 0;
      quoted = 1;
      continue;
    }
    if (c == '[' || c == '{') {
      depth++;
      token = 1;
      quoted = 0;
    } else if (c == ']' || c == '}') {
      if (depth == 0) return s;
      depth--;
      token = 0;
      quoted = 0;
    } else if (c == ',') {
      if (depth == 0 && entry) return s;
      token = 1;
      quoted = 0;
    } else if (c == ':') {
      token = quoted || s + 1 == end || yaml_space(s[1]);
      quoted = 0;
    } else if (!yaml_space(c)) {
      token = 0;
      quoted = 0;
    }
    s++;
  }
  return end;
}

static const char *yaml_find_colon(const char *s, const char *end) {
  if (s < end && (*s == '"' || *s == '\'')) {
    s = yaml_skip_quoted(s, end);
    if (s == NULL) return NULL;
    while (s < end && yaml_space(*s)) s++;
    return s < end && *s == ':' && (s + 1 == end || yaml_space(s[1])) ? s : NULL;
  }
  for (; s < end; s++) {
    if (*s == ':' && (s + 1 == end || yaml_space(s[1]))) return s;
  }
  return NULL;
}

static const char *yaml_scalar_end(const char *start, const char *end) {
  const char *s = start;
  int node = 1;
  while (s < end) {
    const char c = *s;
    if (node) {
      if (c == '"' || c == '\'') {
        s = yaml_skip_quoted(s, end);
        if (s == NULL) return yaml_trim_end(start, end);
        node = 0;
        continue;
      }
      if (c == '[' || c == '{') {
        s = yaml_flow_scan(s + 1, end, 0);
        if (s == end) return yaml_trim_end(start, end);
        s++;
        node = 0;
        continue;
      }
      if (c == '-' && (s + 1 == end || yaml_space(s[1]))) {
        s++;
        continue;
      }
    }
    if (c == '#' && (s == start || yaml_space(s[-1]))) break;
    if (c == ':' && (s + 1 == end || yaml_space(s[1]))) node = 1;
    else if (!yaml_space(c)) node = 0;
    s++;
  }
  return yaml_trim_end(start, s);
}

static int yaml_hex_digit(const char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static int yaml_parse_hex(const char *s, const char *end, const int digits,
                          unsigned int *cp) {
  if (end - s < digits) return 0;
  *cp = 0;
  for (int i = 0; i < digits; i++) {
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

static int yaml_valid_utf8(const char *start, const char *end, const int input,
                           const int plain) {
  const unsigned char *s = (const unsigned char *) start;
  const unsigned char *e = (const unsigned char *) end;
  while (s < e) {
    const unsigned char c = *s++;
    if (c == 0) return 0;
    if (c < 0x80) {
      if (input && ((c < 0x20 && c != '\t' && c != '\n' && c != '\r') ||
                    (plain && c == 0x7F))) return 0;
      continue;
    }
    if (c < 0xC2) return 0;
    if (c < 0xE0) {
      if (e - s < 1 || (s[0] & 0xC0) != 0x80 ||
          (plain && c == 0xC2 && s[0] < 0xA0 && s[0] != 0x85)) return 0;
      s++;
    } else if (c < 0xF0) {
      if (e - s < 2 || (s[0] & 0xC0) != 0x80 || (s[1] & 0xC0) != 0x80 ||
          (c == 0xE0 && s[0] < 0xA0) || (c == 0xED && s[0] >= 0xA0) ||
          (plain && c == 0xEF &&
           ((s[0] == 0xBF && (s[1] == 0xBE || s[1] == 0xBF)) ||
            (s[0] == 0xBB && s[1] == 0xBF)))) return 0;
      s += 2;
    } else if (c < 0xF5) {
      if (e - s < 3 || (s[0] & 0xC0) != 0x80 || (s[1] & 0xC0) != 0x80 ||
          (s[2] & 0xC0) != 0x80 || (c == 0xF0 && s[0] < 0x90) ||
          (c == 0xF4 && s[0] >= 0x90)) return 0;
      s += 3;
    } else {
      return 0;
    }
  }
  return 1;
}

static SEXP yaml_double_quoted(const char *start, const char *end, int *err) {
  if (end - start < 2 || *start != '"') {
    *err = 1;
    return R_NilValue;
  }
  const char *s = start + 1;
  while (s < end && *s != '"' && *s != '\\') {
    const unsigned char c = (unsigned char) *s;
    if (c < 0x20 && c != '\t' && c != '\n') break;
    s++;
  }
  if (s < end && *s == '"' && s + 1 == end) return yaml_string(start + 1, s);
  char *buf = R_alloc((size_t) (end - start) * 3 / 2 + 1, 1);
  char *d = buf;
  memcpy(d, start + 1, (size_t) (s - start - 1));
  d += s - start - 1;
  while (s < end) {
    if (*s == '"') {
      if (s + 1 != end) {
        *err = 1;
        return R_NilValue;
      }
      return Rf_ScalarString(Rf_mkCharLenCE(buf, (int) (d - buf), CE_UTF8));
    }
    unsigned char c = (unsigned char) *s++;
    if (c < 0x20 && c != '\t' && c != '\n') {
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
      case 'a': *d++ = '\a'; break;
      case 'b': *d++ = '\b'; break;
      case 'e': *d++ = 0x1B; break;
      case 'f': *d++ = '\f'; break;
      case 'n': *d++ = '\n'; break;
      case 'r': *d++ = '\r'; break;
      case 't': *d++ = '\t'; break;
      case 'v': *d++ = '\v'; break;
      case ' ': *d++ = ' '; break;
      case '\t': *d++ = '\t'; break;
      case 'N': d = yaml_utf8_encode(d, 0x85); break;
      case '_': d = yaml_utf8_encode(d, 0xA0); break;
      case 'L': d = yaml_utf8_encode(d, 0x2028); break;
      case 'P': d = yaml_utf8_encode(d, 0x2029); break;
      case 'x': {
        unsigned int cp;
        if (!yaml_parse_hex(s, end, 2, &cp) || cp == 0) {
          *err = 1;
          return R_NilValue;
        }
        s += 2;
        d = yaml_utf8_encode(d, cp);
        break;
      }
      case 'u': {
        unsigned int cp;
        if (!yaml_parse_hex(s, end, 4, &cp) || cp == 0) {
          *err = 1;
          return R_NilValue;
        }
        s += 4;
        if (cp >= 0xD800 && cp <= 0xDBFF) {
          unsigned int low;
          if (end - s < 6 || s[0] != '\\' || s[1] != 'u' ||
              !yaml_parse_hex(s + 2, end, 4, &low) || low < 0xDC00 || low > 0xDFFF) {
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
      case 'U': {
        unsigned int cp;
        if (!yaml_parse_hex(s, end, 8, &cp) || cp == 0 || cp > 0x10FFFF ||
            (cp >= 0xD800 && cp <= 0xDFFF)) {
          *err = 1;
          return R_NilValue;
        }
        s += 8;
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
  if (!yaml_valid_utf8(start, end, 1, 1)) {
    *err = 1;
    return R_NilValue;
  }
  const char *s = start + 1;
  while (s < end && *s != '\'') s++;
  if (s < end && s + 1 == end) return yaml_string(start + 1, s);
  char *buf = R_alloc((size_t) (end - start), 1);
  char *d = buf;
  memcpy(d, start + 1, (size_t) (s - start - 1));
  d += s - start - 1;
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
    case '|': case '>': case '&': case '*': case '!': case '%': case '@': case '`':
    case ',': case ']': case '}':
      return 1;
    default:
      return (end - start == 3 && strncmp(start, "---", 3) == 0) ||
        (end - start == 3 && strncmp(start, "...", 3) == 0);
  }
}

static int yaml_block_indicator(const char *start, const char *end) {
  return (*start == '-' || *start == '?') && start + 1 < end && yaml_space(start[1]);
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

static int yaml_flow_plain_valid(const char *start, const char *end) {
  for (; start < end; start++) if (strchr(",[]{}", *start) != NULL) return 0;
  return 1;
}

static R_xlen_t yaml_flow_count(const char *s, const char *end, const char close) {
  R_xlen_t count = 0;
  for (;;) {
    while (s < end && yaml_space(*s)) s++;
    if (s == end || *s == close) break;
    count++;
    s = yaml_flow_scan(s, end, 1);
    if (s == end || *s != ',') break;
    s++;
  }
  return count;
}

static SEXP yaml_inline_value(yaml_inline *, int);

static SEXP yaml_flow_array(yaml_inline *p, const int depth) {
  if (depth > YAML_MAX_DEPTH)
    Rf_error("YAML nesting too deep (maximum depth: %d)", YAML_MAX_DEPTH);
  p->cur++;
  R_xlen_t count = yaml_flow_count(p->cur, p->end, ']');
  SEXP out;
  PROTECT(out = Rf_allocVector(VECSXP, count));
  for (R_xlen_t i = 0; i < count; i++) {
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

static const char *yaml_flow_colon(const char *s, const char *end) {
  if (s < end && (*s == '"' || *s == '\'')) {
    s = yaml_skip_quoted(s, end);
    if (s == NULL) return NULL;
    while (s < end && yaml_space(*s)) s++;
    return s < end && *s == ':' ? s : NULL;
  }
  for (; s < end; s++) {
    if (*s == ',' || *s == '}') break;
    if (*s == ':' && (s + 1 == end || yaml_space(s[1]) || s[1] == ',' || s[1] == '}'))
      return s;
  }
  return NULL;
}

static SEXP yaml_flow_mapping(yaml_inline *p, const int depth) {
  if (depth > YAML_MAX_DEPTH)
    Rf_error("YAML nesting too deep (maximum depth: %d)", YAML_MAX_DEPTH);
  p->cur++;
  R_xlen_t count = yaml_flow_count(p->cur, p->end, '}');
  SEXP out, names;
  PROTECT(out = Rf_allocVector(VECSXP, count));
  PROTECT(names = Rf_allocVector(STRSXP, count));
  Rf_namesgets(out, names);
  for (R_xlen_t i = 0; i < count; i++) {
    yaml_inline_ws(p);
    const char *colon = yaml_flow_colon(p->cur, p->end);
    const char *key_end = colon == NULL ? yaml_flow_scan(p->cur, p->end, 1) : colon;
    if (p->cur < key_end && *p->cur != '"' && *p->cur != '\'' &&
        !yaml_flow_plain_valid(p->cur, key_end)) p->err = 1;
    SEXP key = yaml_parse_key(p->cur, key_end, &p->err);
    if (p->err) {
      UNPROTECT(2);
      return R_NilValue;
    }
    SET_STRING_ELT(names, i, STRING_ELT(key, 0));
    SEXP val = R_NilValue;
    if (colon == NULL) {
      p->cur = key_end;
    } else {
      p->cur = colon + 1;
      yaml_inline_ws(p);
      if (p->cur < p->end && *p->cur != ',' && *p->cur != '}')
        val = yaml_inline_value(p, depth);
    }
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
  p->cur = yaml_flow_scan(start, p->end, 1);
  const char *end = yaml_trim_end(start, p->cur);
  if (start == end) {
    p->err = 1;
    return R_NilValue;
  }
  if (*start != '"' && *start != '\'' && !yaml_flow_plain_valid(start, end)) {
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
  if (!yaml_valid_utf8(start, end, 1, 1)) {
    *err = 1;
    return R_NilValue;
  }
  size_t len = (size_t) (end - start);
  if (yaml_unsupported(start, end) || yaml_block_indicator(start, end) ||
      (len == 1 && (*start == '-' || *start == '?')) ||
      yaml_find_colon(start, end) != NULL) {
    *err = 1;
    return R_NilValue;
  }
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
    const char *point = localeconv()->decimal_point;
    const size_t plen = strlen(point);
    char *buf = R_alloc(len + plen + 1, 1);
    char *d = buf;
    for (const char *s = start; s < end; s++) {
      if (*s == '.') {
        memcpy(d, point, plen);
        d += plen;
      } else {
        *d++ = *s;
      }
    }
    *d = '\0';
    return Rf_ScalarReal(strtod(buf, NULL));
  }
  return yaml_string(start, end);
}

static SEXP yaml_parse_key(const char *start, const char *end, int *err) {
  while (start < end && yaml_space(*start)) start++;
  const int indicator = start < end && yaml_block_indicator(start, end);
  end = yaml_trim_end(start, end);
  if (start == end || indicator || *start == '[' || *start == '{' ||
      yaml_unsupported(start, end)) {
    *err = 1;
    return R_NilValue;
  }
  if (*start == '"') return yaml_double_quoted(start, end, err);
  if (*start == '\'') return yaml_single_quoted(start, end, err);
  if (!yaml_valid_utf8(start, end, 1, 1)) {
    *err = 1;
    return R_NilValue;
  }
  return yaml_string(start, end);
}

static SEXP yaml_parse_block(yaml_parser *, int);
static SEXP yaml_parse_sequence(yaml_parser *, int, int, const yaml_line *);

static const char *yaml_plain_line_end(const char *start, const char *end, int *comment) {
  const char *s = start;
  while (s < end) {
    if (*s == '#' && (s == start || yaml_space(s[-1]))) {
      *comment = 1;
      break;
    }
    s++;
  }
  return yaml_trim_end(start, s);
}

static int yaml_plain_colon(const char *start, const char *end) {
  for (const char *s = start; s < end; s++) {
    if (*s == ':' && (s + 1 == end || yaml_space(s[1]))) return 1;
  }
  return 0;
}

static SEXP yaml_parse_plain(yaml_parser *p, const char *start, const char *end,
                             const char *line_end, const int parent_indent,
                             const int top, const int depth) {
  if (end != yaml_trim_end(start, line_end))
    return yaml_parse_scalar(start, end, depth, &p->err);

  const char *initial = p->cur, *scan = initial, *stop = initial;
  while (scan < p->end) {
    const char *raw_end;
    const char *next = yaml_raw_line(scan, p->end, &raw_end);
    int indent = 0;
    while (scan + indent < raw_end && scan[indent] == ' ') indent++;
    const char *content = scan + indent;
    while (content < raw_end && yaml_space(*content)) content++;
    if (content == raw_end) {
      scan = next;
      continue;
    }
    if (*content == '#') break;
    if ((!top && indent <= parent_indent) ||
        (top && indent == 0 && raw_end - scan >= 3 &&
         (strncmp(scan, "---", 3) == 0 || strncmp(scan, "...", 3) == 0) &&
         (scan + 3 == raw_end || yaml_space(scan[3])))) break;
    int comment = 0;
    const char *content_end = yaml_plain_line_end(content, raw_end, &comment);
    if (content_end == content) break;
    if (yaml_plain_colon(content, content_end)) {
      p->err = 1;
      return R_NilValue;
    }
    stop = next;
    scan = next;
    if (comment) break;
  }
  if (stop == initial) return yaml_parse_scalar(start, end, depth, &p->err);

  char *buf = R_alloc((size_t) (stop - start) + 1, 1);
  char *d = buf;
  memcpy(d, start, (size_t) (end - start));
  d += end - start;
  size_t empty = 0;
  scan = initial;
  while (scan < stop) {
    const char *raw_end;
    const char *next = yaml_raw_line(scan, stop, &raw_end);
    const char *content = scan;
    while (content < raw_end && yaml_space(*content)) content++;
    if (content == raw_end) {
      empty++;
      scan = next;
      continue;
    }
    int comment = 0;
    const char *content_end = yaml_plain_line_end(content, raw_end, &comment);
    if (empty) {
      while (empty--) *d++ = '\n';
    } else {
      *d++ = ' ';
    }
    memcpy(d, content, (size_t) (content_end - content));
    d += content_end - content;
    empty = 0;
    scan = next;
  }
  p->cur = stop;
  return yaml_parse_scalar(buf, d, depth, &p->err);
}

static const char *yaml_quoted_trim(const char *start, const char *end) {
  const char *trim = yaml_trim_end(start, end);
  if (trim == end) return trim;
  const char *slashes = trim;
  while (slashes > start && slashes[-1] == '\\') slashes--;
  return (trim - slashes) % 2 ? trim + 1 : trim;
}

static SEXP yaml_parse_quoted(yaml_parser *p, const char *start, const char *end,
                              const char *line_end, const int parent_indent,
                              const int top, const int depth) {
  const char quote = *start;
  if (yaml_skip_quoted(start, line_end) != NULL)
    return yaml_parse_scalar(start, end, depth, &p->err);

  const char *scan = p->cur, *close = NULL, *stop = NULL;
  while (scan < p->end) {
    const char *raw_end;
    const char *next = yaml_raw_line(scan, p->end, &raw_end);
    int indent = 0;
    while (scan + indent < raw_end && scan[indent] == ' ') indent++;
    const char *content = scan + indent;
    while (content < raw_end && yaml_space(*content)) content++;
    if (content < raw_end) {
      if (!top && indent <= parent_indent) {
        p->err = 1;
        return R_NilValue;
      }
      if (indent == 0 && raw_end - scan >= 3 &&
          (strncmp(scan, "---", 3) == 0 || strncmp(scan, "...", 3) == 0) &&
          (scan + 3 == raw_end || yaml_space(scan[3]))) {
        p->err = 1;
        return R_NilValue;
      }
    }
    const char *s = scan;
    while (s < raw_end) {
      if (*s == quote) {
        if (quote == '\'' && s + 1 < raw_end && s[1] == '\'') {
          s += 2;
          continue;
        }
        close = s;
        break;
      }
      if (quote == '"' && *s == '\\' && s + 1 < raw_end) s++;
      s++;
    }
    if (close != NULL) {
      const char *trailing = close + 1;
      while (trailing < raw_end && yaml_space(*trailing)) trailing++;
      if (trailing < raw_end && (*trailing != '#' || trailing == close + 1)) {
        p->err = 1;
        return R_NilValue;
      }
      stop = next;
      break;
    }
    scan = next;
  }
  if (close == NULL) {
    p->err = 1;
    return R_NilValue;
  }

  char *buf = R_alloc((size_t) (stop - start) + 1, 1);
  char *d = buf;
  scan = start;
  int first = 1, escaped = 0;
  size_t empty = 0;
  while (scan < stop) {
    const char *raw_end;
    const char *next = yaml_raw_line(scan, stop, &raw_end);
    const int last = close >= scan && close < raw_end;
    const char *content = scan;
    if (!first) {
      while (content < raw_end && yaml_space(*content)) content++;
    }
    const char *content_end = last ? close + 1 :
      quote == '"' ? yaml_quoted_trim(content, raw_end) : yaml_trim_end(content, raw_end);
    int escaped_break = 0;
    if (!last && quote == '"' && raw_end > content && raw_end[-1] == '\\') {
      int odd = 0;
      for (const char *s = content; s < raw_end; s++) {
        if (*s == '\\') odd = !odd;
        else odd = 0;
      }
      if (odd) {
        content_end = raw_end - 1;
        escaped_break = 1;
      }
    }
    if (!last && content == content_end && !escaped_break) {
      empty++;
      escaped = 0;
    } else {
      if (!first) {
        if (empty) {
          while (empty--) *d++ = '\n';
        } else if (!escaped) {
          *d++ = ' ';
        }
      }
      memcpy(d, content, (size_t) (content_end - content));
      d += content_end - content;
      empty = 0;
      escaped = escaped_break;
    }
    first = 0;
    scan = next;
  }
  p->cur = stop;
  return yaml_parse_scalar(buf, d, depth, &p->err);
}

typedef struct yaml_flow_state_s {
  size_t depth;
  int token, quoted, plain, plain_multiline, quote_multiline, err;
  char quote;
} yaml_flow_state;

static const char *yaml_flow_line(yaml_flow_state *state, const char *start,
                                  const char *end, const char **comment) {
  *comment = end;
  const char *s = start;
  while (s < end) {
    const char c = *s;
    if (state->quote) {
      if (c == state->quote) {
        if (state->quote == '\'' && s + 1 < end && s[1] == '\'') {
          s += 2;
          continue;
        }
        state->quote = 0;
        state->token = 0;
        state->quoted = 1;
        state->plain = 0;
      } else if (state->quote == '"' && c == '\\' && s + 1 < end) {
        s++;
      }
      s++;
      continue;
    }
    if (c == '#' && (s == start || yaml_space(s[-1]))) {
      *comment = s;
      return NULL;
    }
    if (state->token && (c == '"' || c == '\'')) {
      state->quote = c;
      state->plain = 0;
      state->plain_multiline = 0;
      state->quote_multiline = 0;
    } else if (c == '[' || c == '{') {
      state->depth++;
      state->token = 1;
      state->quoted = 0;
      state->plain = 0;
      state->plain_multiline = 0;
    } else if (c == ']' || c == '}') {
      state->depth--;
      state->token = 0;
      state->quoted = 0;
      state->plain = 0;
      state->plain_multiline = 0;
      if (state->depth == 0) return s;
    } else if (c == ',') {
      state->token = 1;
      state->quoted = 0;
      state->plain = 0;
      state->plain_multiline = 0;
    } else if (c == ':') {
      state->token = state->quoted || s + 1 == end || yaml_space(s[1]) ||
        s[1] == ',' || s[1] == '}';
      if ((state->quoted && state->quote_multiline) ||
          (state->plain && state->plain_multiline && state->token)) state->err = 1;
      state->quoted = 0;
      state->plain = !state->token;
      if (state->token) state->plain_multiline = 0;
    } else if (!yaml_space(c)) {
      state->token = 0;
      state->quoted = 0;
      state->plain = 1;
    }
    s++;
  }
  return NULL;
}

static SEXP yaml_parse_flow(yaml_parser *p, const char *start, const char *end,
                            const char *line_end, const int parent_indent,
                            const int top, const int depth) {
  yaml_flow_state state = {0};
  const char *comment;
  if (yaml_flow_line(&state, start, line_end, &comment) != NULL)
    return yaml_parse_scalar(start, end, depth, &p->err);

  const char *scan = p->cur, *close = NULL, *stop = NULL;
  while (scan < p->end) {
    const char *raw_end;
    const char *next = yaml_raw_line(scan, p->end, &raw_end);
    int indent = 0;
    while (scan + indent < raw_end && scan[indent] == ' ') indent++;
    const char *content = scan + indent;
    while (content < raw_end && yaml_space(*content)) content++;
    if (content < raw_end) {
      if (!top && indent <= parent_indent) {
        p->err = 1;
        return R_NilValue;
      }
      if (indent == 0 && raw_end - scan >= 3 &&
          (strncmp(scan, "---", 3) == 0 || strncmp(scan, "...", 3) == 0) &&
          (scan + 3 == raw_end || yaml_space(scan[3]))) {
        p->err = 1;
        return R_NilValue;
      }
    }
    if (state.quote) state.quote_multiline = 1;
    if (state.plain) state.plain_multiline = 1;
    close = yaml_flow_line(&state, scan, raw_end, &comment);
    if (state.err) {
      p->err = 1;
      return R_NilValue;
    }
    if (close != NULL) {
      const char *trailing = close + 1;
      while (trailing < raw_end && yaml_space(*trailing)) trailing++;
      if (trailing < raw_end && (*trailing != '#' || trailing == close + 1)) {
        p->err = 1;
        return R_NilValue;
      }
      stop = next;
      break;
    }
    scan = next;
  }
  if (close == NULL) {
    p->err = 1;
    return R_NilValue;
  }

  char *buf = R_alloc((size_t) (stop - start) + 1, 1);
  char *d = buf;
  memset(&state, 0, sizeof(state));
  scan = start;
  int first = 1, escaped = 0;
  size_t empty = 0;
  while (scan < stop) {
    const char *raw_end;
    const char *next = yaml_raw_line(scan, stop, &raw_end);
    yaml_flow_state next_state = state;
    const char *line_close = yaml_flow_line(&next_state, scan, raw_end, &comment);
    const int last = line_close != NULL;
    const char *limit = last ? line_close + 1 : comment;
    const char *content = scan;
    if (!first) {
      while (content < limit && yaml_space(*content)) content++;
    }
    const char *content_end = last ? limit : next_state.quote == '"' ?
      yaml_quoted_trim(content, limit) : yaml_trim_end(content, limit);
    int escaped_break = 0;
    if (!last && next_state.quote == '"' && limit > content && limit[-1] == '\\') {
      int odd = 0;
      for (const char *s = content; s < limit; s++) {
        if (*s == '\\') odd = !odd;
        else odd = 0;
      }
      if (odd) {
        content_end = limit - 1;
        escaped_break = 1;
      }
    }
    if (!last && content == content_end && !escaped_break) {
      if (comment < raw_end && empty) {
        p->err = 1;
        return R_NilValue;
      }
      if (comment == raw_end) {
        empty++;
        escaped = 0;
      }
    } else {
      if (!first) {
        if (empty) {
          if (!state.quote && !state.plain) {
            p->err = 1;
            return R_NilValue;
          }
          if (state.plain && strchr(",[]{}:", *content) != NULL) {
            p->err = 1;
            return R_NilValue;
          }
          while (empty--) *d++ = '\n';
        } else if (!escaped) {
          *d++ = ' ';
        }
      }
      memcpy(d, content, (size_t) (content_end - content));
      d += content_end - content;
      empty = 0;
      escaped = escaped_break;
      first = 0;
    }
    state = next_state;
    scan = next;
  }
  p->cur = stop;
  return yaml_parse_scalar(buf, d, depth, &p->err);
}

static SEXP yaml_parse_value(yaml_parser *p, const char *start, const char *end,
                             const char *line_end, const int parent_indent,
                             const int top, const int depth) {
  if (*start == '"' || *start == '\'')
    return yaml_parse_quoted(p, start, end, line_end, parent_indent, top, depth);
  if (*start == '[' || *start == '{')
    return yaml_parse_flow(p, start, end, line_end, parent_indent, top, depth);
  return yaml_parse_plain(p, start, end, line_end, parent_indent, top, depth);
}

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

  int content_indent = parent_indent + (explicit_indent ? explicit_indent : 1);
  const char *scan = p->cur, *line_end;
  if (!explicit_indent) {
    int leading = 0;
    while (scan < p->end) {
      const char *next = yaml_raw_line(scan, p->end, &line_end);
      int indent = 0;
      while (scan + indent < line_end && scan[indent] == ' ') indent++;
      if (scan + indent < line_end) {
        if (indent > parent_indent) {
          if (indent < leading) {
            p->err = 1;
            return R_NilValue;
          }
          content_indent = indent;
        }
        break;
      }
      if (indent > leading) leading = indent;
      scan = next;
    }
    if (leading > content_indent) content_indent = leading;
  }

  scan = p->cur;
  while (scan < p->end) {
    const char *next = yaml_raw_line(scan, p->end, &line_end);
    int indent = 0;
    while (scan + indent < line_end && scan[indent] == ' ') indent++;
    if (scan + indent < line_end && indent < content_indent) {
      if (indent > parent_indent) {
        p->err = 1;
        return R_NilValue;
      }
      break;
    }
    scan = next;
  }
  const char *stop = scan;
  if (!yaml_valid_utf8(p->cur, stop, 1, 1)) {
    p->err = 1;
    return R_NilValue;
  }

  char *buf = R_alloc((size_t) (stop - p->cur) + 2, 1);
  char *d = buf;
  int text = 0, text_break = 0, spaced = 0;
  size_t empty = 0;
  scan = p->cur;
  while (scan < stop) {
    const char *next = yaml_raw_line(scan, stop, &line_end);
    const int line_break = next > line_end;
    const char *content = scan;
    while (content < line_end && content - scan < content_indent && *content == ' ') content++;
    if (content == line_end) {
      if (line_break) empty++;
    } else {
      const int more = yaml_space(*content);
      size_t breaks = text ? empty + 1 : empty;
      if (text && folded && !spaced && !more) {
        if (empty == 0) *d++ = ' ';
        breaks = empty;
      }
      while (breaks--) *d++ = '\n';
      memcpy(d, content, (size_t) (line_end - content));
      d += line_end - content;
      text = 1;
      text_break = line_break;
      spaced = more;
      empty = 0;
    }
    scan = next;
  }
  p->cur = stop;
  if (chomp >= 0 && text && text_break) *d++ = '\n';
  if (chomp > 0) {
    while (empty--) *d++ = '\n';
  }
  return Rf_ScalarString(Rf_mkCharLenCE(buf, (int) (d - buf), CE_UTF8));
}

static SEXP yaml_parse_mapping(yaml_parser *p, const int indent, const int depth,
                               const yaml_line *compact) {
  if (depth > YAML_MAX_DEPTH)
    Rf_error("YAML nesting too deep (maximum depth: %d)", YAML_MAX_DEPTH);
  if (compact != NULL) p->cur = compact->next;
  R_xlen_t count = yaml_count_siblings(p, indent, 0) + (compact != NULL);
  if (p->err || count == 0) {
    p->err = 1;
    return R_NilValue;
  }

  SEXP out, names;
  PROTECT(out = Rf_allocVector(VECSXP, count));
  PROTECT(names = Rf_allocVector(STRSXP, count));
  Rf_namesgets(out, names);

  for (R_xlen_t i = 0; i < count; i++) {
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

    const char *value_end = yaml_scalar_end(line.start, line.end);
    const char *colon = yaml_find_colon(line.start, value_end);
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
    while (value < value_end && yaml_space(*value)) value++;
    SEXP val;
    if (value == value_end) {
      yaml_line child;
      if (yaml_peek_line(p, &child) &&
          (child.indent > indent || (child.indent == indent && yaml_sequence_entry(&child)))) {
        val = child.indent == indent ? yaml_parse_sequence(p, indent, depth + 1, NULL) :
          yaml_parse_block(p, depth + 1);
      } else {
        val = R_NilValue;
      }
    } else if (*value == '|' || *value == '>') {
      val = yaml_parse_block_scalar(p, indent, value, value_end);
    } else {
      val = yaml_parse_value(p, value, value_end, line.end, indent, 0, depth);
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
  R_xlen_t count = yaml_count_siblings(p, indent, 1) + (compact != NULL);
  if (p->err || count == 0) {
    p->err = 1;
    return R_NilValue;
  }
  SEXP out;
  PROTECT(out = Rf_allocVector(VECSXP, count));

  for (R_xlen_t i = 0; i < count; i++) {
    yaml_line line;
    if (i == 0 && compact != NULL) {
      line = *compact;
    } else {
      if (!yaml_peek_line(p, &line) || line.indent != indent || !yaml_sequence_entry(&line)) {
        p->err = 1;
        UNPROTECT(1);
        return R_NilValue;
      }
      p->cur = line.next;
    }
    const char *value = line.start + 1;
    int tab = 0;
    while (value < line.end && yaml_space(*value)) tab |= *value++ == '\t';
    const char *value_end = yaml_scalar_end(value, line.end);
    const char *colon = value != value_end && *value != '[' && *value != '{' ?
      yaml_find_colon(value, value_end) : NULL;
    const int nested = colon == NULL && value != value_end && *value == '-' &&
      (value + 1 == value_end || yaml_space(value[1]));
    SEXP val;
    if (tab && (colon != NULL || nested)) {
      p->err = 1;
      val = R_NilValue;
    } else if (colon != NULL) {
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
      } else if (nested) {
        yaml_line entry = line;
        entry.start = value;
        entry.end = value_end;
        entry.indent += (int) (value - line.start);
        val = yaml_parse_sequence(p, entry.indent, depth + 1, &entry);
      } else if (*value == '|' || *value == '>') {
        val = yaml_parse_block_scalar(p, indent, value, value_end);
      } else {
        val = yaml_parse_value(p, value, value_end, line.end, indent, 0, depth);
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
  if (yaml_sequence_entry(&line)) return yaml_parse_sequence(p, line.indent, depth, NULL);
  const char *end = yaml_scalar_end(line.start, line.end);
  if (*line.start != '[' && *line.start != '{' && yaml_find_colon(line.start, end) != NULL)
    return yaml_parse_mapping(p, line.indent, depth, NULL);

  p->cur = line.next;
  if (*line.start == '|' || *line.start == '>')
    return yaml_parse_block_scalar(p, line.indent, line.start, end);
  return yaml_parse_value(p, line.start, end, line.end, line.indent - 1, 1, depth);
}

// minimal YAML encoder --------------------------------------------------------

static void yaml_encode_indent(nano_buf *buf, const int indent) {
  nano_buf_ensure(buf, (size_t) indent);
  memset(buf->buf + buf->cur, ' ', (size_t) indent);
  buf->cur += (size_t) indent;
}

static void yaml_encode_string(nano_buf *buf, const char *s) {
  if (!yaml_valid_utf8(s, s + strlen(s), 0, 0)) {
    if (buf->len) free(buf->buf);
    Rf_error("YAML strings must be valid UTF-8");
  }
  nano_buf_char(buf, '"');
  while (*s) {
    const char *start = s;
    unsigned char c;
    while ((c = (unsigned char) *s) >= 0x20 && c != 0x7F &&
           c != '"' && c != '\\' && c != 0xC2 && c != 0xEF) s++;
    if (s > start) {
      nano_buf_str(buf, start, (size_t) (s - start));
      continue;
    }
    switch (*s) {
      case '"': nano_buf_str(buf, "\\\"", 2); break;
      case '\\': nano_buf_str(buf, "\\\\", 2); break;
      case '\n': nano_buf_str(buf, "\\n", 2); break;
      case '\r': nano_buf_str(buf, "\\r", 2); break;
      case '\t': nano_buf_str(buf, "\\t", 2); break;
      case '\b': nano_buf_str(buf, "\\b", 2); break;
      case '\f': nano_buf_str(buf, "\\f", 2); break;
      default: {
        const unsigned char *u = (const unsigned char *) s;
        unsigned int cp = 0;
        if (u[0] < 0x20 || u[0] == 0x7F) {
          cp = u[0];
        } else if (u[0] == 0xC2 && u[1] >= 0x80 && u[1] <= 0x9F) {
          cp = u[1];
          s++;
        } else if (u[0] == 0xEF && u[1] == 0xBF && (u[2] == 0xBE || u[2] == 0xBF)) {
          cp = 0xFFC0 | (u[2] & 0x3F);
          s += 2;
        }
        if (cp) {
          char esc[7];
          snprintf(esc, sizeof(esc), "\\u%04x", cp);
          nano_buf_str(buf, esc, 6);
        } else {
          nano_buf_char(buf, *s);
        }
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
      return XLENGTH(x) > 1;
    default:
      return 0;
  }
}

static void yaml_encode_value(nano_buf *, SEXP, int);

static void yaml_encode_element(nano_buf *buf, SEXP x, const R_xlen_t i) {
  char tmp[40];
  int len;
  switch (TYPEOF(x)) {
    case LGLSXP: {
      const int val = LOGICAL(x)[i];
      nano_buf_str(buf, val == NA_LOGICAL ? "null" : val ? "true" : "false",
                   val == NA_LOGICAL ? 4 : val ? 4 : 5);
      break;
    }
    case INTSXP:
      if (INTEGER(x)[i] == NA_INTEGER) {
        nano_buf_str(buf, "null", 4);
      } else {
        len = snprintf(tmp, sizeof(tmp), "%d", INTEGER(x)[i]);
        nano_buf_str(buf, tmp, (size_t) len);
      }
      break;
    case REALSXP: {
      const double val = REAL(x)[i];
      if (ISNA(val)) {
        nano_buf_str(buf, "null", 4);
      } else if (ISNAN(val)) {
        nano_buf_str(buf, ".nan", 4);
      } else if (!R_FINITE(val)) {
        nano_buf_str(buf, val < 0 ? "-.inf" : ".inf", val < 0 ? 5 : 4);
      } else {
        len = snprintf(tmp, sizeof(tmp), "%.17g", val);
        if (len >= (int) sizeof(tmp)) len = (int) sizeof(tmp) - 1;
        int n = 0;
        for (int j = 0; j < len; j++) {
          const char c = tmp[j];
          if ((c >= '0' && c <= '9') || c == '-' || c == '+' || c == 'e') tmp[n++] = c;
          else if (n == 0 || tmp[n - 1] != '.') tmp[n++] = '.';
        }
        nano_buf_str(buf, tmp, (size_t) n);
      }
      break;
    }
    default: {
      SEXP s = STRING_ELT(x, i);
      if (s == NA_STRING) nano_buf_str(buf, "null", 4);
      else yaml_encode_string(buf, Rf_translateCharUTF8(s));
    }
  }
}

static void yaml_encode_sequence(nano_buf *buf, SEXP x, const int indent) {
  R_xlen_t n = XLENGTH(x);
  const int atomic = TYPEOF(x) != VECSXP;
  for (R_xlen_t i = 0; i < n; i++) {
    if (i > 0) nano_buf_char(buf, '\n');
    yaml_encode_indent(buf, indent);
    nano_buf_char(buf, '-');
    if (atomic) {
      nano_buf_char(buf, ' ');
      yaml_encode_element(buf, x, i);
      continue;
    }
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

static void yaml_encode_mapping(nano_buf *buf, SEXP x, const int indent) {
  R_xlen_t n = XLENGTH(x);
  SEXP names = PROTECT(Rf_getAttrib(x, R_NamesSymbol));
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
  UNPROTECT(1);
}

static void yaml_encode_scalar(nano_buf *buf, SEXP x) {
  switch (TYPEOF(x)) {
    case LGLSXP: case INTSXP: case REALSXP: case STRSXP:
      if (XLENGTH(x) == 0) nano_buf_str(buf, "[]", 2);
      else yaml_encode_element(buf, x, 0);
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
      yaml_encode_sequence(buf, x, indent);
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
  if (buf.cur > (size_t) INT_MAX) {
    NANO_FREE(buf);
    Rf_error("YAML output exceeds maximum string length");
  }

  SEXP out;
  PROTECT(out = Rf_allocVector(STRSXP, 1));
  SET_STRING_ELT(out, 0, Rf_mkCharLenCE((char *) buf.buf, (int) buf.cur, CE_UTF8));
  NANO_FREE(buf);
  UNPROTECT(1);
  return out;
}

static int yaml_version_directive(const yaml_line *line) {
  const char *start = line->start;
  const char *end = yaml_scalar_end(start, line->end);
  if (end - start < 5 || memcmp(start, "%YAML", 5) != 0) return 0;
  start += 5;
  if (start == end || !yaml_space(*start)) return 0;
  while (start < end && yaml_space(*start)) start++;
  return end - start == 3 && memcmp(start, "1.2", 3) == 0;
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
  if (!yaml_valid_utf8(p.cur, p.end, 1, 0)) return Rf_allocVector(VECSXP, 0);
  if (p.end - p.cur >= 3 && memcmp(p.cur, "\xef\xbb\xbf", 3) == 0) p.cur += 3;

  yaml_line line;
  SEXP out = NULL;
  int directive = 0;
  if (yaml_peek_line(&p, &line) && line.indent == 0 && *line.start == '%') {
    directive = 1;
    p.err = !yaml_version_directive(&line);
    p.cur = line.next;
  }
  if (!p.err && yaml_peek_line(&p, &line) && line.indent == 0 &&
      line.end - line.start >= 3 && strncmp(line.start, "---", 3) == 0 &&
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
        out = yaml_parse_value(&p, value, value_end, line.end, line.indent - 1, 1, 1);
      }
    }
  } else if (directive) {
    p.err = 1;
  }
  if (p.err) return Rf_allocVector(VECSXP, 0);

  if (out == NULL) {
    if (yaml_peek_line(&p, &line) &&
        !(line.indent == 0 && line.end - line.start >= 3 &&
          strncmp(line.start, "...", 3) == 0 &&
          yaml_scalar_end(line.start, line.end) - line.start == 3))
      out = yaml_parse_block(&p, 1);
    else
      out = R_NilValue;
  }
  if (!p.err && yaml_peek_line(&p, &line)) {
    const char *end = yaml_scalar_end(line.start, line.end);
    if (line.indent == 0 && end - line.start == 3 && strncmp(line.start, "...", 3) == 0)
      p.cur = line.next;
    else p.err = 1;
  }
  if (!p.err && yaml_peek_line(&p, &line)) p.err = 1;
  if (p.err) return Rf_allocVector(VECSXP, 0);
  return out;
}
