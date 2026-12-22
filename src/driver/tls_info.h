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
 * What a TLS connection is, kept for its requests (::GHSRV_TlsInfo). A
 * request outlives its connection, so the record copies everything the
 * connection's TLS would otherwise be read for, and is reference counted:
 * one reference is the driver's, and one is each request's.
 */

#ifndef GHOTI_IO_GHSRV_SRC_DRIVER_TLS_INFO_H
#define GHOTI_IO_GHSRV_SRC_DRIVER_TLS_INFO_H

#include <ghoti.io/http-server/macros.h>

#include <ghoti.io/http-server/allocator.h>
#include <ghoti.io/http-server/request.h>

#include <ghoti.io/net/conn.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct GHSRV_TlsRecord GHSRV_TlsRecord;

/**
 * @brief Read @p conn's TLS, its handshake complete, into a record holding
 *        one reference, the caller's.
 *
 * @param allocator Where it comes from; it must outlive every reference.
 * @return ::GHSRV_OK; ::GHSRV_ERR_OOM; ::GHSRV_ERR_INVALID for a connection
 *         that answers no TLS question.
 */
GHSRV_Result ghsrv_tls_record_create(const GNIO_Conn * conn,
    const GHSRV_Allocator * allocator, GHSRV_TlsRecord ** out_record);

/**
 * @brief Make @p prior the record @p record replaced, taking the caller's
 *        reference to it.
 *
 * What a request read from the older record stays readable for as long as
 * any reference to the newer one is held, however many authentications the
 * connection has been through. Call it once, right after creating @p record.
 */
void ghsrv_tls_record_chain(GHSRV_TlsRecord * record, GHSRV_TlsRecord * prior);

/** @brief Take another reference; any thread. NULL gives NULL. */
GHSRV_TlsRecord * ghsrv_tls_record_retain(GHSRV_TlsRecord * record);

/** @brief Give one back; the last frees the record. NULL does nothing. */
void ghsrv_tls_record_release(GHSRV_TlsRecord * record);

/** @brief The record's facts; NULL gives NULL. */
const GHSRV_TlsInfo * ghsrv_tls_record_info(const GHSRV_TlsRecord * record);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHSRV_SRC_DRIVER_TLS_INFO_H
