/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io HTTP Server.
 *
 * Ghoti.io HTTP Server is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io HTTP Server is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License
 * for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * A form sent as `multipart/form-data` (RFC 7578, RFC 2046 section 5.1), read
 * as it arrives: the fit example's uploads.
 *
 * The reader is given the content in whatever pieces it comes in and keeps none
 * of it. What it holds is this structure and no more, however large the form:
 * the head of the part it is in, and how much of a delimiter it has matched.
 * What a part holds is counted and hashed (FNV-1a, 64 bits) as it goes by.
 */

#ifndef GHSRV_EXAMPLES_FIT_UPLOAD_H
#define GHSRV_EXAMPLES_FIT_UPLOAD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/** The most parts. */
#define FIT_PARTS_MAX 8
/** The most octets of a part's head, its empty line included. */
#define FIT_PART_HEAD_MAX 1024
/** The longest boundary (RFC 2046 section 5.1.1). */
#define FIT_BOUNDARY_MAX 70
/** The longest name of a field, and of a file. */
#define FIT_FIELD_MAX 64
#define FIT_FILENAME_MAX 255

/** What became of the content so far. */
typedef enum FitUploadResult {
  FIT_UPLOAD_OK = 0,
  FIT_UPLOAD_MALFORMED, ///< It is no such form: 400.
  FIT_UPLOAD_TOO_LARGE, ///< Past one of the bounds above: 413.
} FitUploadResult;

/** One part. */
typedef struct FitPart {
  char name[FIT_FIELD_MAX + 1];
  char filename[FIT_FILENAME_MAX + 1]; ///< As sent; never a path to open.
  bool has_filename;
  uint64_t bytes;
  uint64_t hash;
} FitPart;

/** Where in the form the reader is. */
typedef enum FitUploadState {
  FIT_UPLOAD_PREAMBLE = 0, ///< Before the first delimiter; ignored.
  FIT_UPLOAD_DELIMITED,    ///< After a delimiter, on its line.
  FIT_UPLOAD_DASH,         ///< After one `-` there: the last has two.
  FIT_UPLOAD_PADDING,      ///< After blanks there.
  FIT_UPLOAD_LINE_FEED,    ///< After its CR.
  FIT_UPLOAD_HEAD,
  FIT_UPLOAD_BODY,
  FIT_UPLOAD_EPILOGUE,     ///< After the last delimiter; ignored.
} FitUploadState;

typedef struct FitUpload {
  char delimiter[4 + FIT_BOUNDARY_MAX]; ///< CRLF, `--` and the boundary.
  size_t delimiter_len;
  size_t matched;
  bool borrowed; ///< The CRLF matched is the empty line's, not the part's.
  FitUploadState state;
  FitUploadResult result; ///< Once it is not OK, nothing more is read.
  char head[FIT_PART_HEAD_MAX];
  size_t head_len;
  FitPart parts[FIT_PARTS_MAX];
  size_t part_count;
} FitUpload;

static inline int fit_upload_same(
    const char * text, size_t len, const char * lower) {
  if (strlen(lower) != len) {
    return 0;
  }
  for (size_t i = 0; i < len; i++) {
    const char c = text[i];
    if ((c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c) != lower[i]) {
      return 0;
    }
  }
  return 1;
}

/**
 * The next `; name=value` of a field's value, from @p at on: 1 when there is
 * one, 0 at the end, and -1 when what is there is none. The value is copied
 * without its quotes; a longer one than @p size holds is cut, with @p out_len
 * its whole length. In quotes, a backslash stands before a quote or another
 * backslash; before anything else it is itself, as browsers send it.
 */
static inline int fit_upload_parameter(const char * text, size_t len,
    size_t * at, const char ** out_name, size_t * out_name_len, char * value,
    size_t size, size_t * out_len) {
  size_t i = *at;
  size_t n = 0;
  while (i < len && (text[i] == ' ' || text[i] == '\t')) {
    i++;
  }
  if (i == len) {
    return 0;
  }
  if (text[i++] != ';') {
    return -1;
  }
  while (i < len && (text[i] == ' ' || text[i] == '\t')) {
    i++;
  }
  *out_name = text + i;
  while (i < len && text[i] != '=' && text[i] != ';' && text[i] != ' ' &&
      text[i] != '\t' && text[i] != '"') {
    i++;
  }
  *out_name_len = (size_t)(text + i - *out_name);
  if (*out_name_len == 0 || i == len || text[i++] != '=') {
    return -1;
  }
  const int quoted = i < len && text[i] == '"';
  i += quoted ? 1 : 0;
  for (;; i++) {
    if (i == len) {
      if (quoted) {
        return -1;
      }
      break;
    }
    char c = text[i];
    if (quoted && c == '"') {
      i++;
      break;
    }
    if (!quoted && (c == ';' || c == ' ' || c == '\t')) {
      break;
    }
    if (quoted && c == '\\' && i + 1 < len &&
        (text[i + 1] == '"' || text[i + 1] == '\\')) {
      c = text[++i];
    }
    if (n + 1 < size) {
      value[n] = c;
    }
    n++;
  }
  value[n < size ? n : size - 1] = '\0';
  *out_len = n;
  *at = i;
  return 1;
}

/** Whether RFC 2046 section 5.1.1 lets a boundary have this octet; a blank
 *  only inside it. */
static inline int fit_upload_boundary_octet(char c) {
  return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
      (c >= 'a' && c <= 'z') ||
      (c != '\0' && strchr("'()+_,-./:=? ", c) != NULL);
}

/** Begins, by the request's `Content-Type`; 0 when that is not a form of this
 *  kind with one usable boundary. */
static inline int fit_upload_begin(
    FitUpload * u, const char * type, size_t len) {
  static const char kind[] = "multipart/form-data";
  char boundary[FIT_BOUNDARY_MAX + 2];
  size_t boundary_len = 0;
  int found = 0;
  memset(u, 0, sizeof *u);
  if (len < sizeof kind - 1 ||
      !fit_upload_same(type, sizeof kind - 1, kind)) {
    return 0;
  }
  for (size_t at = sizeof kind - 1;;) {
    char value[FIT_BOUNDARY_MAX + 2];
    const char * name = NULL;
    size_t name_len = 0;
    size_t value_len = 0;
    const int r = fit_upload_parameter(
        type, len, &at, &name, &name_len, value, sizeof value, &value_len);
    if (r < 0) {
      return 0;
    }
    if (r == 0) {
      break;
    }
    if (fit_upload_same(name, name_len, "boundary")) {
      memcpy(boundary, value, sizeof boundary);
      boundary_len = value_len;
      found++;
    }
  }
  if (found != 1 || boundary_len == 0 || boundary_len > FIT_BOUNDARY_MAX ||
      boundary[boundary_len - 1] == ' ') {
    return 0;
  }
  for (size_t i = 0; i < boundary_len; i++) {
    if (!fit_upload_boundary_octet(boundary[i])) {
      return 0;
    }
  }
  memcpy(u->delimiter, "\r\n--", 4);
  memcpy(u->delimiter + 4, boundary, boundary_len);
  u->delimiter_len = 4 + boundary_len;
  // The first delimiter needs no line before it: the content's start is one.
  u->matched = 2;
  return 1;
}

/** Takes the head that is held whole, and begins its part. */
static inline FitUploadResult fit_upload_head(FitUpload * u) {
  FitPart * part = &u->parts[u->part_count];
  int dispositions = 0;
  int names = 0;
  if (u->part_count == FIT_PARTS_MAX) {
    return FIT_UPLOAD_TOO_LARGE;
  }
  memset(part, 0, sizeof *part);
  // The empty line's own CRLF is left out: every line here ends with one.
  for (size_t at = 0; at < u->head_len - 2;) {
    const char * line = u->head + at;
    size_t len = 0;
    while (line[len] != '\r') {
      if (line[len] == '\0') {
        return FIT_UPLOAD_MALFORMED;
      }
      len++;
    }
    if (line[len + 1] != '\n') {
      return FIT_UPLOAD_MALFORMED; // A CR with no LF.
    }
    at += len + 2;
    const char * colon = (const char *)memchr(line, ':', len);
    if (colon == NULL || colon == line || line[0] == ' ' || line[0] == '\t') {
      return FIT_UPLOAD_MALFORMED;
    }
    if (!fit_upload_same(
            line, (size_t)(colon - line), "content-disposition")) {
      continue;
    }
    const char * value = colon + 1;
    size_t value_len = len - (size_t)(value - line);
    while (value_len > 0 && (*value == ' ' || *value == '\t')) {
      value++;
      value_len--;
    }
    if (++dispositions > 1 || value_len < 9 ||
        !fit_upload_same(value, 9, "form-data")) {
      return FIT_UPLOAD_MALFORMED;
    }
    for (size_t p = 9;;) {
      char text[FIT_FILENAME_MAX + 1];
      const char * name = NULL;
      size_t name_len = 0;
      size_t n = 0;
      const int r = fit_upload_parameter(
          value, value_len, &p, &name, &name_len, text, sizeof text, &n);
      if (r < 0) {
        return FIT_UPLOAD_MALFORMED;
      }
      if (r == 0) {
        break;
      }
      if (fit_upload_same(name, name_len, "name")) {
        if (n > FIT_FIELD_MAX) {
          return FIT_UPLOAD_TOO_LARGE;
        }
        memcpy(part->name, text, n + 1);
        names++;
      } else if (fit_upload_same(name, name_len, "filename")) {
        if (n > FIT_FILENAME_MAX) {
          return FIT_UPLOAD_TOO_LARGE;
        }
        if (part->has_filename) {
          return FIT_UPLOAD_MALFORMED;
        }
        memcpy(part->filename, text, n + 1);
        part->has_filename = true;
      }
    }
  }
  if (names != 1) {
    return FIT_UPLOAD_MALFORMED;
  }
  part->hash = UINT64_C(0xcbf29ce484222325);
  u->part_count++;
  return FIT_UPLOAD_OK;
}

static inline void fit_upload_keep(
    FitPart * part, const char * data, size_t len) {
  for (size_t i = 0; i < len; i++) {
    part->hash = (part->hash ^ (uint8_t)data[i]) * UINT64_C(0x100000001b3);
  }
  part->bytes += len;
}

/** Whether @p c ends the delimiter being matched. What had been matched of one
 *  that is none after all is the part's. */
static inline int fit_upload_match(FitUpload * u, char c) {
  FitPart * part =
      u->state == FIT_UPLOAD_BODY ? &u->parts[u->part_count - 1] : NULL;
  if (c != u->delimiter[u->matched]) {
    if (part != NULL) {
      const size_t from = u->borrowed ? 2 : 0;
      fit_upload_keep(part, u->delimiter + from, u->matched - from);
    }
    u->borrowed = false;
    // A CR is only ever the delimiter's first, so a new match can begin here
    // and nowhere earlier.
    u->matched = c == '\r' ? 1 : 0;
    if (u->matched == 0 && part != NULL) {
      fit_upload_keep(part, &c, 1);
    }
    return 0;
  }
  if (++u->matched < u->delimiter_len) {
    return 0;
  }
  u->matched = 0;
  return 1;
}

static inline FitUploadResult fit_upload_octet(FitUpload * u, char c) {
  switch (u->state) {
  case FIT_UPLOAD_PREAMBLE:
  case FIT_UPLOAD_BODY:
    if (fit_upload_match(u, c)) {
      u->state = FIT_UPLOAD_DELIMITED;
    }
    return FIT_UPLOAD_OK;
  case FIT_UPLOAD_DELIMITED:
    if (c == '-') {
      u->state = FIT_UPLOAD_DASH;
      return FIT_UPLOAD_OK;
    }
    u->state = FIT_UPLOAD_PADDING;
    return fit_upload_octet(u, c);
  case FIT_UPLOAD_DASH:
    u->state = FIT_UPLOAD_EPILOGUE;
    return c == '-' ? FIT_UPLOAD_OK : FIT_UPLOAD_MALFORMED;
  case FIT_UPLOAD_PADDING:
    if (c == '\r') {
      u->state = FIT_UPLOAD_LINE_FEED;
      return FIT_UPLOAD_OK;
    }
    return c == ' ' || c == '\t' ? FIT_UPLOAD_OK : FIT_UPLOAD_MALFORMED;
  case FIT_UPLOAD_LINE_FEED:
    u->state = FIT_UPLOAD_HEAD;
    u->head_len = 0;
    return c == '\n' ? FIT_UPLOAD_OK : FIT_UPLOAD_MALFORMED;
  case FIT_UPLOAD_HEAD:
    if (u->head_len == sizeof u->head) {
      return FIT_UPLOAD_TOO_LARGE;
    }
    u->head[u->head_len++] = c;
    if (u->head_len >= 4 &&
        memcmp(u->head + u->head_len - 4, "\r\n\r\n", 4) == 0) {
      // A part with nothing in it, not even an empty line's worth, ends right
      // here: the empty line is then the delimiter's own.
      u->state = FIT_UPLOAD_BODY;
      u->matched = 2;
      u->borrowed = true;
      return fit_upload_head(u);
    }
    // A part with no head has no name.
    return u->head_len == 2 && memcmp(u->head, "\r\n", 2) == 0
        ? FIT_UPLOAD_MALFORMED
        : FIT_UPLOAD_OK;
  case FIT_UPLOAD_EPILOGUE:
    break;
  }
  return FIT_UPLOAD_OK;
}

/** Takes the next of the content; what comes after a refusal is not read. */
static inline FitUploadResult fit_upload_feed(
    FitUpload * u, const uint8_t * data, size_t len) {
  for (size_t i = 0; i < len && u->result == FIT_UPLOAD_OK; i++) {
    u->result = fit_upload_octet(u, (char)data[i]);
  }
  return u->result;
}

/** What the whole of it was: a form its last delimiter did not end is cut
 *  short. */
static inline FitUploadResult fit_upload_end(const FitUpload * u) {
  return u->result != FIT_UPLOAD_OK ? u->result
      : u->state == FIT_UPLOAD_EPILOGUE
      ? FIT_UPLOAD_OK
      : FIT_UPLOAD_MALFORMED;
}

#endif // GHSRV_EXAMPLES_FIT_UPLOAD_H
