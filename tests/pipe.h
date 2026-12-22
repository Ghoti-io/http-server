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
 * @file pipe.h
 *
 * A pipe whose write end is a stdio stream, for a test of what is written to a
 * reader that is slow, or gone.
 */

#ifndef GHOTI_IO_GHSRV_TESTS_PIPE_H
#define GHOTI_IO_GHSRV_TESTS_PIPE_H

#ifdef _WIN32
#include <windows.h>

#include <fcntl.h>
#include <io.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

#include <cstdio>
#include <string>

struct TestPipe {
  int ends[2] = {-1, -1}; // to read from, and to write to
  std::FILE * in = nullptr;

  bool Open() {
#ifdef _WIN32
    if (_pipe(ends, 65536, _O_BINARY) != 0) {
      return false;
    }
    in = _fdopen(ends[1], "wb");
#else
    if (pipe(ends) != 0) {
      return false;
    }
    in = fdopen(ends[1], "w");
#endif
    return in != nullptr;
  }

  // Up to @p size octets, waiting for the first; 0 when the write end is
  // closed.
  size_t Read(char * out, size_t size) {
#ifdef _WIN32
    const int n = _read(ends[0], out, static_cast<unsigned>(size));
#else
    const ssize_t n = read(ends[0], out, size);
#endif
    return n > 0 ? static_cast<size_t>(n) : 0;
  }

  // Writes until there is no room for one octet more.
  bool Fill() {
    const std::string some(4096, 'x');
    if (!Wait(false)) {
      return false;
    }
    while (Write(some.data(), some.size())) {
    }
    while (Write(some.data(), 1)) {
    }
    return Wait(true);
  }

  void CloseRead() {
#ifdef _WIN32
    _close(ends[0]);
#else
    close(ends[0]);
#endif
  }

private:
  // Whether a write waits for room.
  bool Wait(bool on) {
#ifdef _WIN32
    DWORD mode = on ? PIPE_WAIT : PIPE_NOWAIT;
    return SetNamedPipeHandleState(
               reinterpret_cast<HANDLE>(_get_osfhandle(ends[1])), &mode,
               nullptr, nullptr) != 0;
#else
    return fcntl(ends[1], F_SETFL, on ? 0 : O_NONBLOCK) == 0;
#endif
  }
  bool Write(const char * data, size_t size) {
#ifdef _WIN32
    return _write(ends[1], data, static_cast<unsigned>(size)) > 0;
#else
    return write(ends[1], data, size) > 0;
#endif
  }
};

#endif // GHOTI_IO_GHSRV_TESTS_PIPE_H
