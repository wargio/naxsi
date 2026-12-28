// SPDX-FileCopyrightText: 2016-2019, Thibault 'bui' Koechlin <tko@nbs-system.com>
// SPDX-License-Identifier: GPL-3.0-or-later

#include <ngx_config.h>

#include <naxsi.h>
#include <naxsi_macros.h>

extern ngx_http_rule_t nx_int__invalid_json;
extern ngx_http_rule_t nx_int__uncommon_hex_encoding;

void
ngx_http_naxsi_rawbody_parse(ngx_http_request_ctx_t* ctx,
                             ngx_http_request_t*     r,
                             u_char*                 src,
                             u_int                   len);

#define json_char(x) ((x)->src + (x)->off)

ngx_int_t
ngx_http_nx_json_forward(ngx_json_t* js)
{
  while (js->off < js->len && is_whitespace(*json_char(js))) {
    js->off++;
  }
  js->c = *json_char(js);
  return (NGX_OK);
}

/*
** used to fast forward in json POSTS,
** we skip whitespaces/tab/CR/LF
*/
ngx_int_t
ngx_http_nx_json_seek(ngx_json_t* js, unsigned char seek)
{
  ngx_http_nx_json_forward(js);
  if (js->c != seek) {
    return (NGX_ERROR);
  }
  return (NGX_OK);
}

/*
** parses 4 hex digits of a \uXXXX escape.
*/
static ngx_int_t
nx_json_hex4(const u_char* s, ngx_uint_t* cp)
{
  ngx_uint_t i, v = 0;
  u_char     c;

  for (i = 0; i < 4; i++) {
    c = s[i];
    v <<= 4;
    if (c >= '0' && c <= '9') {
      v |= (ngx_uint_t)(c - '0');
    } else if ((c | 0x20) >= 'a' && (c | 0x20) <= 'f') {
      v |= (ngx_uint_t)((c | 0x20) - 'a' + 10);
    } else {
      return (NGX_ERROR);
    }
  }
  *cp = v;
  return (NGX_OK);
}

/*
** encodes a code point as UTF-8, returns the number of bytes written.
** lone surrogates are encoded as 3 bytes (WTF-8), as most JSON
** decoders accept them.
*/
static size_t
nx_json_utf8(u_char* d, ngx_uint_t cp)
{
  if (cp < 0x80) {
    d[0] = (u_char)cp;
    return (1);
  }
  if (cp < 0x800) {
    d[0] = (u_char)(0xC0 | (cp >> 6));
    d[1] = (u_char)(0x80 | (cp & 0x3F));
    return (2);
  }
  if (cp < 0x10000) {
    d[0] = (u_char)(0xE0 | (cp >> 12));
    d[1] = (u_char)(0x80 | ((cp >> 6) & 0x3F));
    d[2] = (u_char)(0x80 | (cp & 0x3F));
    return (3);
  }
  d[0] = (u_char)(0xF0 | (cp >> 18));
  d[1] = (u_char)(0x80 | ((cp >> 12) & 0x3F));
  d[2] = (u_char)(0x80 | ((cp >> 6) & 0x3F));
  d[3] = (u_char)(0x80 | (cp & 0x3F));
  return (4);
}

/*
** decodes the JSON escape sequences of a quoted string into a new
** buffer, so that rules are matched against what the backend will see
** (ie "\u003c" is '<'). The decoded string is never longer than the
** encoded one. Null bytes are replaced with '0' and counted, like
** naxsi_unescape() does.
*/
static ngx_int_t
nx_json_unescape(ngx_json_t* js, ngx_str_t* str, ngx_uint_t* nullbytes)
{
  u_char *   s, *end, *d, *out;
  ngx_uint_t cp, lo;

  out = ngx_pnalloc(js->r->pool, str->len + 1);
  if (!out) {
    return (NGX_ERROR);
  }

  s   = str->data;
  end = str->data + str->len;
  d   = out;

  while (s < end) {
    if (*s != '\\') {
      *d++ = *s++;
      continue;
    }
    if (s + 1 >= end) {
      return (NGX_ERROR);
    }
    s++;
    switch (*s) {
      case '"':
      case '\\':
      case '/':
        *d++ = *s;
        break;
      case 'b':
        *d++ = '\b';
        break;
      case 'f':
        *d++ = '\f';
        break;
      case 'n':
        *d++ = '\n';
        break;
      case 'r':
        *d++ = '\r';
        break;
      case 't':
        *d++ = '\t';
        break;
      case 'u':
        if (end - s < 5 || nx_json_hex4(s + 1, &cp) != NGX_OK) {
          return (NGX_ERROR);
        }
        s += 4;
        /* high surrogate followed by a low surrogate */
        if (cp >= 0xD800 && cp <= 0xDBFF && end - s >= 7 && s[1] == '\\' && s[2] == 'u' &&
            nx_json_hex4(s + 3, &lo) == NGX_OK && lo >= 0xDC00 && lo <= 0xDFFF) {
          cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
          s += 6;
        }
        if (cp == 0) {
          (*nullbytes)++;
          *d++ = '0';
        } else {
          d += nx_json_utf8(d, cp);
        }
        break;
      default:
        /* invalid escape sequence */
        return (NGX_ERROR);
    }
    s++;
  }
  *d        = 0;
  str->data = out;
  str->len  = d - out;
  return (NGX_OK);
}

/*
** extract a quoted strings,
** JSON spec only supports double-quoted strings,
** so do we.
** escape sequences are decoded, nullbytes is set to the number
** of decoded null bytes (\u0000).
*/
ngx_int_t
ngx_http_nx_json_quoted(ngx_json_t* js, ngx_str_t* ve, ngx_uint_t* nullbytes)
{
  u_char *  vn_start, *vn_end;
  ngx_int_t escaped = 0;

  vn_start = vn_end = NULL;
  *nullbytes        = 0;

  return_value_if(*json_char(js) != '"', NGX_ERROR);
  js->off++;
  vn_start = json_char(js);
  /* extract varname inbetween "..."*/
  while (js->off < js->len) {
    /* skip next character if backslashed */
    if (*json_char(js) == '\\') {
      escaped = 1;
      js->off += 2;
      if (js->off >= js->len) {
        return (NGX_ERROR);
      }
      continue;
    }
    if (*json_char(js) == '"') {
      vn_end = json_char(js);
      js->off++;
      break;
    }
    js->off++;
  }
  if (!vn_start || !vn_end) {
    return (NGX_ERROR);
  }
  if (!*vn_start || !*vn_end) {
    return (NGX_ERROR);
  }
  ve->data = vn_start;
  ve->len  = vn_end - vn_start;
  if (escaped) {
    return (nx_json_unescape(js, ve, nullbytes));
  }
  return (NGX_OK);
}

/*
** an array is values separated by ','
*/
ngx_int_t
ngx_http_nx_json_array(ngx_json_t* js)
{
  ngx_http_nx_json_forward(js);
  if (js->c != '[' || js->depth > JSON_MAX_DEPTH)
    return (NGX_ERROR);
  js->off++;
  ngx_http_nx_json_forward(js);
  if (js->c == ']') {
    /* empty array */
    js->off++;
    return (NGX_OK);
  }
  do {
    if (ngx_http_nx_json_val(js) != NGX_OK) {
      return (NGX_ERROR);
    }
    ngx_http_nx_json_forward(js);
    if (js->c != ',')
      break;
    js->off++;
  } while (js->off < js->len);

  ngx_http_nx_json_forward(js);
  if (js->c != ']') {
    return (NGX_ERROR);
  }
  js->off++;
  return (NGX_OK);
}

ngx_int_t
ngx_http_nx_json_val(ngx_json_t* js)
{
  ngx_str_t  val, ckey;
  ngx_str_t  empty     = ngx_string("");
  ngx_uint_t nullbytes = 0;

  val.data = NULL;
  val.len  = 0;

  ngx_http_nx_json_forward(js);
  if (js->c == '"') {
    if (ngx_http_nx_json_quoted(js, &val, &nullbytes) != NGX_OK) {
      return (NGX_ERROR);
    }
    if (nullbytes > 0) {
      ngx_http_apply_rulematch_v_n(
        &nx_int__uncommon_hex_encoding, js->ctx, js->r, &js->ckey, &val, BODY, 1, 0);
    }
    /* parse extracted values. */
    if (js->loc_cf->body_rules) {
      ngx_http_basestr_ruleset_n(
        js->r->pool, &js->ckey, &val, js->loc_cf->body_rules, js->r, js->ctx, BODY);
    }
    if (js->main_cf->body_rules) {
      ngx_http_basestr_ruleset_n(
        js->r->pool, &js->ckey, &val, js->main_cf->body_rules, js->r, js->ctx, BODY);
    }
    NX_DEBUG(_debug_json,
             NGX_LOG_DEBUG_HTTP,
             js->r->connection->log,
             0,
             "quoted-JSON '%V' : '%V'",
             &(js->ckey),
             &(val));
    return (NGX_OK);
  }
  if ((js->c >= '0' && js->c <= '9') || js->c == '-') {
    val.data = json_char(js);
    while (js->off < js->len &&
           ((*json_char(js) >= '0' && *json_char(js) <= '9') || *json_char(js) == '.' ||
            *json_char(js) == '+' || *json_char(js) == '-' || *json_char(js) == 'e' ||
            *json_char(js) == 'E')) {
      val.len++;
      js->off++;
    }
    /* parse extracted values. */
    if (js->loc_cf->body_rules) {
      ngx_http_basestr_ruleset_n(
        js->r->pool, &js->ckey, &val, js->loc_cf->body_rules, js->r, js->ctx, BODY);
    }
    if (js->main_cf->body_rules) {
      ngx_http_basestr_ruleset_n(
        js->r->pool, &js->ckey, &val, js->main_cf->body_rules, js->r, js->ctx, BODY);
    }
    NX_DEBUG(_debug_json,
             NGX_LOG_DEBUG_HTTP,
             js->r->connection->log,
             0,
             "JSON '%V' : '%V'",
             &(js->ckey),
             &(val));
    return (NGX_OK);
  }
  if (!strncasecmp((const char*)json_char(js), (const char*)"true", 4) ||
      !strncasecmp((const char*)json_char(js), (const char*)"false", 5) ||
      !strncasecmp((const char*)json_char(js), (const char*)"null", 4)) {
    js->c = *json_char(js);
    /* we don't check static values, do we ?! */
    val.data = json_char(js);
    if (js->c == 'F' || js->c == 'f') {
      js->off += 5;
      val.len = 5;
    } else {
      js->off += 4;
      val.len = 4;
    }
    /* parse extracted values. */
    if (js->loc_cf->body_rules) {
      ngx_http_basestr_ruleset_n(
        js->r->pool, &js->ckey, &val, js->loc_cf->body_rules, js->r, js->ctx, BODY);
    }
    if (js->main_cf->body_rules) {
      ngx_http_basestr_ruleset_n(
        js->r->pool, &js->ckey, &val, js->main_cf->body_rules, js->r, js->ctx, BODY);
    }
    NX_DEBUG(_debug_json,
             NGX_LOG_DEBUG_HTTP,
             js->r->connection->log,
             0,
             "JSON '%V' : '%V'",
             &(js->ckey),
             &(val));
    return (NGX_OK);
  }

  if (js->c == '[') {
    /*
    ** the values of the array belong to the current key: keep it, the
    ** objects in the array would otherwise leave their last key behind,
    ** and the next values would be checked (and whitelisted) as such,
    ** ie. {"a":[{"wl_name":""},"<payload>"]} checked as wl_name.
    */
    ckey = js->ckey;
    js->depth++;
    if (ngx_http_nx_json_array(js) != NGX_OK) {
      return (NGX_ERROR);
    }
    js->depth--;
    js->ckey = ckey;
    return (NGX_OK);
  }
  if (js->c == '{') {
    /*
    ** if sub-struct, parse key without value :
    ** "foobar" : { "bar" : [1,2,3]} => "foobar" parsed alone.
    ** this is to avoid "foobar" left unparsed, as we won't have
    ** key/value here with "foobar" as a key.
    */
    if (js->loc_cf->body_rules) {
      ngx_http_basestr_ruleset_n(
        js->r->pool, &js->ckey, &empty, js->loc_cf->body_rules, js->r, js->ctx, BODY);
    }
    if (js->main_cf->body_rules) {
      ngx_http_basestr_ruleset_n(
        js->r->pool, &js->ckey, &empty, js->main_cf->body_rules, js->r, js->ctx, BODY);
    }
    NX_DEBUG(_debug_json,
             NGX_LOG_DEBUG_HTTP,
             js->r->connection->log,
             0,
             "sub-struct-JSON '%V' : {...}",
             &(js->ckey));

    ckey = js->ckey;
    js->depth++;
    if (ngx_http_nx_json_obj(js) != NGX_OK) {
      return (NGX_ERROR);
    }
    js->depth--;
    js->ckey = ckey;
    return (NGX_OK);
  }
  return (NGX_ERROR);
}

ngx_int_t
ngx_http_nx_json_obj(ngx_json_t* js)
{
  ngx_uint_t nullbytes = 0;

  ngx_http_nx_json_forward(js);
  if (js->c != '{' || js->depth > JSON_MAX_DEPTH)
    return (NGX_ERROR);
  js->off++;
  ngx_http_nx_json_forward(js);
  if (js->c == '}') {
    /* empty object */
    js->off++;
    return (NGX_OK);
  }
  do {
    if (ngx_http_nx_json_quoted(js, &(js->ckey), &nullbytes) != NGX_OK) {
      return (NGX_ERROR);
    }
    if (nullbytes > 0) {
      ngx_http_apply_rulematch_v_n(
        &nx_int__uncommon_hex_encoding, js->ctx, js->r, &js->ckey, NULL, BODY, 1, 1);
    }
    if (ngx_http_nx_json_seek(js, ':') != NGX_OK) {
      return (NGX_ERROR);
    }
    js->off++;
    ngx_http_nx_json_forward(js);
    if (ngx_http_nx_json_val(js) != NGX_OK) {
      return (NGX_ERROR);
    }
    ngx_http_nx_json_forward(js);
    /* another element ? */
    if (js->c != ',') {
      break;
    }
    js->off++;
    ngx_http_nx_json_forward(js);
  } while (js->off < js->len);

  ngx_http_nx_json_forward(js);
  if (js->c != '}') {
    return (NGX_ERROR);
  }
  js->off++;
  return (NGX_OK);
}

/*
** Fallback used when the body is not valid JSON and the request is not
** already blocked (ie. internal rule 15 is whitelisted, or learning mode):
** what the parser did not reach must not be silently skipped, as a
** lenient backend parser (NaN in Python, comments or single quotes in
** Json.NET, trailing data with a Go json.Decoder...) may still read it.
** Every string of the body (double or single quoted, valid escapes
** decoded) is checked as an anonymous BODY variable: keys are not trusted
** to name the values here, so name based whitelists do not apply. The raw
** body is then checked against the RAW_BODY rules.
*/
static void
nx_json_inspect_unparsed(ngx_json_t* js)
{
  u_char *   s, *end, *d, *out, quote;
  ngx_uint_t cp, lo, nullbytes;
  ngx_str_t  name = ngx_string("");
  ngx_str_t  data;

  out = ngx_pnalloc(js->r->pool, js->len + 1);
  if (!out) {
    return;
  }
  s   = js->src;
  end = js->src + js->len;
  while (s < end && ((!js->ctx->block || js->ctx->learning) && !js->ctx->drop)) {
    if (*s != '"' && *s != '\'') {
      s++;
      continue;
    }
    quote     = *s++;
    d         = out;
    nullbytes = 0;
    while (s < end && *s != quote) {
      if (*s != '\\' || s + 1 >= end) {
        *d++ = *s++;
        continue;
      }
      s++;
      switch (*s) {
        case 'b':
          *d++ = '\b';
          break;
        case 'f':
          *d++ = '\f';
          break;
        case 'n':
          *d++ = '\n';
          break;
        case 'r':
          *d++ = '\r';
          break;
        case 't':
          *d++ = '\t';
          break;
        case 'u':
          if (end - s < 5 || nx_json_hex4(s + 1, &cp) != NGX_OK) {
            *d++ = '\\';
            *d++ = *s;
            break;
          }
          s += 4;
          if (cp >= 0xD800 && cp <= 0xDBFF && end - s >= 7 && s[1] == '\\' && s[2] == 'u' &&
              nx_json_hex4(s + 3, &lo) == NGX_OK && lo >= 0xDC00 && lo <= 0xDFFF) {
            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
            s += 6;
          }
          if (cp == 0) {
            nullbytes++;
            *d++ = '0';
          } else {
            d += nx_json_utf8(d, cp);
          }
          break;
        default:
          /* \" \' \\ \/ and the invalid escapes: keep the character */
          *d++ = *s;
          break;
      }
      s++;
    }
    /* skip the closing quote */
    s++;
    *d        = 0;
    data.data = out;
    data.len  = d - out;
    if (!data.len) {
      continue;
    }
    if (nullbytes > 0) {
      ngx_http_apply_rulematch_v_n(
        &nx_int__uncommon_hex_encoding, js->ctx, js->r, &name, &data, BODY, 1, 0);
    }
    if (js->loc_cf->body_rules) {
      ngx_http_basestr_ruleset_n(
        js->r->pool, &name, &data, js->loc_cf->body_rules, js->r, js->ctx, BODY);
    }
    if (js->main_cf->body_rules) {
      ngx_http_basestr_ruleset_n(
        js->r->pool, &name, &data, js->main_cf->body_rules, js->r, js->ctx, BODY);
    }
  }
  /* works in place on the body (a copy made by the caller) */
  if ((!js->ctx->block || js->ctx->learning) && !js->ctx->drop) {
    ngx_http_naxsi_rawbody_parse(js->ctx, js->r, js->src, js->len);
  }
}

/*
** Parse a JSON request
*/
void
ngx_http_naxsi_json_parse(ngx_http_request_ctx_t* ctx,
                          ngx_http_request_t*     r,
                          u_char*                 src,
                          u_int                   len)
{
  ngx_json_t* js;
  ngx_int_t   invalid = 0;

  js = ngx_pcalloc(r->pool, sizeof(ngx_json_t));
  if (!js)
    return;
  js->json.data = js->src = src;
  js->json.len = js->len = len;
  js->r                  = r;
  js->ctx                = ctx;
  js->loc_cf             = ngx_http_get_module_loc_conf(r, ngx_http_naxsi_module);
  js->main_cf            = ngx_http_get_module_main_conf(r, ngx_http_naxsi_module);

  if (ngx_http_nx_json_val(js) != NGX_OK) {
    NX_DEBUG(_debug_json,
             NGX_LOG_DEBUG_HTTP,
             js->r->connection->log,
             0,
             "nx_json_val returned error, apply invalid_json.");
    invalid = 1;
  } else {
    /* trailing data after the JSON value */
    ngx_http_nx_json_forward(js);
    invalid = js->off != js->len;
  }
  if (invalid) {
    ngx_http_apply_rulematch_v_n(&nx_int__invalid_json, ctx, r, NULL, NULL, BODY, 1, 0);
    if ((!ctx->block || ctx->learning) && !ctx->drop) {
      nx_json_inspect_unparsed(js);
    }
  }
  return;
}
