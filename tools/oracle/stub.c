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
 */

// A server that does nothing: in the examples' place, it says where it
// listens, closes each connection it accepts and stops cleanly when it is told
// to. interop.py runs the cases against it. None may pass, and none may say
// what a planted defect is known by.

#include <arpa/inet.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void on_stop(int sig) {
  (void)sig;
  _exit(0);
}

int main(int argc, char ** argv) {
  signal(SIGTERM, on_stop);
  signal(SIGINT, on_stop);
  signal(SIGHUP, SIG_IGN);
  signal(SIGPIPE, SIG_IGN);
  int port = 0;
  for (int i = 1; i + 1 < argc; i++) {
    if (strcmp(argv[i], "--port") == 0) {
      port = atoi(argv[i + 1]);
    }
  }
  struct sockaddr_in at;
  memset(&at, 0, sizeof at);
  at.sin_family = AF_INET;
  at.sin_port = htons((unsigned short)port);
  at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t len = sizeof at;
  const int one = 1;
  const int s = socket(AF_INET, SOCK_STREAM, 0);
  if (s < 0 || setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) != 0 ||
      bind(s, (struct sockaddr *)&at, sizeof at) != 0 || listen(s, 128) != 0 ||
      getsockname(s, (struct sockaddr *)&at, &len) != 0) {
    perror("stub");
    return 1;
  }
  printf("listening on 127.0.0.1:%d\n", ntohs(at.sin_port));
  fflush(stdout);
  for (;;) {
    const int c = accept(s, NULL, NULL);
    if (c >= 0) {
      // What has come is read, so that the close is one and not a reset.
      char data[4096];
      usleep(20000);
      (void)!recv(c, data, sizeof data, MSG_DONTWAIT);
      close(c);
    }
  }
}
