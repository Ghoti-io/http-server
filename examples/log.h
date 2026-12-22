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
 * A log that no thread of a server waits for. Whoever reads a log can stop
 * reading it, and a disk can hang; a loop that wrote to one itself would stand
 * still with it, and every other loop behind the same lock. So a line is only
 * put in a queue (::log_put), and a thread of the log's own writes it. The
 * queue has a bound: past it a line is dropped, and the log says how many were,
 * where they are missing: `log dropped=N`.
 */

#ifndef GHSRV_EXAMPLES_LOG_H
#define GHSRV_EXAMPLES_LOG_H

#include <ghoti.io/cutil/cond.h>
#include <ghoti.io/cutil/mutex.h>
#include <ghoti.io/cutil/thread.h>

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/** The most lines that wait, and the most octets in them. */
#define LOG_LINES_MAX ((size_t)16384)
#define LOG_BYTES_MAX ((size_t)8 << 20)
/** How long ::log_close waits for what is still to be written. */
#define LOG_CLOSE_MS 2000

typedef struct LogLine {
  char * data;      ///< The log's to free.
  size_t len;
  uint64_t dropped; ///< Lines that should have come before it.
} LogLine;

typedef struct Log {
  FILE * file;
  GCU_Thread thread;
  GCU_MUTEX_T lock; ///< Guards what follows. Never held over a write.
  GCU_Cond changed;
  LogLine * lines;  ///< A ring.
  size_t first;
  size_t count;
  size_t bytes;     ///< In the queue, and of what is being written.
  uint64_t missing; ///< Dropped since the last line that was queued.
  uint64_t dropped; ///< Dropped ever.
  int closing;
  int closed;       ///< The thread has done with the log.
} Log;

// Whether it was written. What cannot be is lost, as a dropped line is.
static inline int log_write(Log * log, const LogLine * line) {
  int ok = 1;
  if (line->dropped > 0) {
    ok = fprintf(log->file, "log dropped=%llu\n",
             (unsigned long long)line->dropped) > 0;
  }
  return line->data == NULL ||
          fwrite(line->data, 1, line->len, log->file) == line->len
      ? ok
      : 0;
}

static inline GCU_THREAD_FUNC_RETURN_T GCU_THREAD_FUNC_CALLING_CONVENTION
log_main(GCU_THREAD_FUNC_ARG_T arg) {
  Log * log = (Log *)arg;
  int failing = 0; // Do not try again to say what is missing until there is more.
  (void)GCU_MUTEX_LOCK(log->lock);
  for (;;) {
    while (log->count == 0 && (log->missing == 0 || failing) &&
        !log->closing) {
      (void)gcu_cond_wait(&log->changed, &log->lock);
    }
    if (log->count == 0 && (log->missing == 0 || failing)) {
      break;
    }
    // All there is, and then one flush for it.
    int ok = 1;
    uint64_t lines = 0; // taken here, each counted as dropped if it is lost
    uint64_t said = 0;  // missing before them, and counted when they were
    size_t bytes = 0;
    while (log->count > 0) {
      const LogLine line = log->lines[log->first];
      log->first = (log->first + 1) % LOG_LINES_MAX;
      log->count--;
      (void)GCU_MUTEX_UNLOCK(log->lock);
      ok = log_write(log, &line) && ok;
      free(line.data);
      lines++;
      said += line.dropped;
      bytes += line.len;
      (void)GCU_MUTEX_LOCK(log->lock);
      if (bytes > LOG_BYTES_MAX / 4) {
        break;
      }
    }
    LogLine last = {NULL, 0, 0};
    if (log->count == 0) {
      last.dropped = log->missing;
      log->missing = 0;
    }
    (void)GCU_MUTEX_UNLOCK(log->lock);
    ok = log_write(log, &last) && ok;
    ok = fflush(log->file) == 0 && ok;
    clearerr(log->file);
    (void)GCU_MUTEX_LOCK(log->lock);
    log->bytes -= bytes;
    failing = !ok;
    if (!ok) {
      // How much of it arrived is not known: all of it is called missing.
      log->missing += lines + said + last.dropped;
      log->dropped += lines;
    }
  }
  log->closed = 1;
  // Under the lock: whoever waits for it frees the log.
  (void)gcu_cond_broadcast(&log->changed);
  (void)GCU_MUTEX_UNLOCK(log->lock);
  return 0;
}

/** A log to @p file, which has to stay open until ::log_close; NULL when it
 *  cannot be made. */
static inline Log * log_open(FILE * file) {
  Log * log = (Log *)calloc(1, sizeof *log);
  if (log == NULL) {
    return NULL;
  }
  log->file = file;
  log->lines = (LogLine *)calloc(LOG_LINES_MAX, sizeof *log->lines);
  if (log->lines != NULL && GCU_MUTEX_CREATE(log->lock) == 0) {
    if (gcu_cond_create(&log->changed) == 0) {
      if (gcu_thread_create(&log->thread, log_main, log) == 0) {
        return log;
      }
      (void)gcu_cond_destroy(&log->changed);
    }
    (void)GCU_MUTEX_DESTROY(log->lock);
  }
  free(log->lines);
  free(log);
  return NULL;
}

/** Queues a line, its line break included, and takes @p data, from malloc();
 *  NULL is a line there was no memory for. Waits for no writing. Any thread. */
static inline void log_put(Log * log, char * data, size_t len) {
  (void)GCU_MUTEX_LOCK(log->lock);
  if (data == NULL || log->count == LOG_LINES_MAX ||
      len > LOG_BYTES_MAX - log->bytes) {
    log->missing++;
    log->dropped++;
    free(data);
  } else {
    LogLine * line = &log->lines[(log->first + log->count) % LOG_LINES_MAX];
    line->data = data;
    line->len = len;
    line->dropped = log->missing;
    log->missing = 0;
    log->count++;
    log->bytes += len;
  }
  (void)gcu_cond_signal(&log->changed);
  (void)GCU_MUTEX_UNLOCK(log->lock);
}

/** Queues what is said; with no @p log, writes it to standard error at once,
 *  which is for before a server runs. A line fits 1024 octets. */
#if defined(__GNUC__) && !defined(_WIN32)
__attribute__((format(printf, 2, 3)))
#endif
static inline void log_say(Log * log, const char * format, ...) {
  char text[1024];
  va_list args;
  va_start(args, format);
  const int n = vsnprintf(text, sizeof text, format, args);
  va_end(args);
  if (n < 0) {
    return;
  }
  const size_t len = (size_t)n < sizeof text ? (size_t)n : sizeof text - 1;
  if (log == NULL) {
    (void)fwrite(text, 1, len, stderr);
    return;
  }
  char * data = (char *)malloc(len);
  if (data != NULL) {
    memcpy(data, text, len);
  }
  log_put(log, data, len);
}

/** How many lines have been dropped. */
static inline uint64_t log_dropped(Log * log) {
  (void)GCU_MUTEX_LOCK(log->lock);
  const uint64_t n = log->dropped;
  (void)GCU_MUTEX_UNLOCK(log->lock);
  return n;
}

/**
 * Writes what is still queued and frees the log; NULL does nothing. No other
 * thread may use it any more. 0 when that took longer than @p ms: whoever reads
 * the log does not, so its thread, which cannot be ended, is left with it, and
 * the file has to stay open. A program then leaves by `_Exit`, since `exit`
 * would wait for the same file.
 */
static inline int log_close(Log * log, int ms) {
  if (log == NULL) {
    return 1;
  }
  (void)GCU_MUTEX_LOCK(log->lock);
  log->closing = 1;
  (void)gcu_cond_broadcast(&log->changed);
  while (!log->closed) {
    if (gcu_cond_timedwait(&log->changed, &log->lock, ms) != 0) {
      break;
    }
  }
  const int closed = log->closed;
  (void)GCU_MUTEX_UNLOCK(log->lock);
  if (!closed) {
    return 0;
  }
  (void)gcu_thread_join(log->thread);
  (void)gcu_cond_destroy(&log->changed);
  (void)GCU_MUTEX_DESTROY(log->lock);
  free(log->lines);
  free(log);
  return 1;
}

#endif // GHSRV_EXAMPLES_LOG_H
