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
 * @file namespace.h
 *
 * Maps every public name of this library into its version namespace.
 *
 * Kept in one file rather than beside each declaration: a type rename has to
 * be in effect before any struct tag that uses the name, and an internal
 * header may define such a tag without including the public header that
 * declares the typedef.
 *
 * Internal names are here too. They are hidden from the shared library, but
 * the static archive carries them, and a program that links two versions'
 * archives would otherwise get one version's internals for both.
 *
 * `make check-symbols` fails if an exported symbol, or a global symbol of the
 * archive, is missing from this list.
 */

#ifndef GHOTI_IO_GHSRV_NAMESPACE_H
#define GHOTI_IO_GHSRV_NAMESPACE_H

#include <ghoti.io/http-server/libver.h>

/// @cond HIDDEN_SYMBOLS

/* Public types. GCU_* names are cutil's, and cutil has already renamed them. */
#define GHSRV_Allocator GHOTIIO_HTTP_SERVER(GHSRV_Allocator)
#define GHSRV_Completion GHOTIIO_HTTP_SERVER(GHSRV_Completion)
#define GHSRV_CompletionFn GHOTIIO_HTTP_SERVER(GHSRV_CompletionFn)
#define GHSRV_Engine GHOTIIO_HTTP_SERVER(GHSRV_Engine)
#define GHSRV_EngineCloseState GHOTIIO_HTTP_SERVER(GHSRV_EngineCloseState)
#define GHSRV_EngineEvent GHOTIIO_HTTP_SERVER(GHSRV_EngineEvent)
#define GHSRV_EngineEventType GHOTIIO_HTTP_SERVER(GHSRV_EngineEventType)
#define GHSRV_EngineKind GHOTIIO_HTTP_SERVER(GHSRV_EngineKind)
#define GHSRV_Field GHOTIIO_HTTP_SERVER(GHSRV_Field)
#define GHSRV_Handler GHOTIIO_HTTP_SERVER(GHSRV_Handler)
#define GHSRV_Limits GHOTIIO_HTTP_SERVER(GHSRV_Limits)
#define GHSRV_ReadFn GHOTIIO_HTTP_SERVER(GHSRV_ReadFn)
#define GHSRV_ReleaseFn GHOTIIO_HTTP_SERVER(GHSRV_ReleaseFn)
#define GHSRV_Request GHOTIIO_HTTP_SERVER(GHSRV_Request)
#define GHSRV_RequestHead GHOTIIO_HTTP_SERVER(GHSRV_RequestHead)
#define GHSRV_ResponseHead GHOTIIO_HTTP_SERVER(GHSRV_ResponseHead)
#define GHSRV_Result GHOTIIO_HTTP_SERVER(GHSRV_Result)
#define GHSRV_Role GHOTIIO_HTTP_SERVER(GHSRV_Role)
#define GHSRV_Server GHOTIIO_HTTP_SERVER(GHSRV_Server)
#define GHSRV_ServerConfig GHOTIIO_HTTP_SERVER(GHSRV_ServerConfig)
#define GHSRV_ServerStats GHOTIIO_HTTP_SERVER(GHSRV_ServerStats)
#define GHSRV_ListenerConfig GHOTIIO_HTTP_SERVER(GHSRV_ListenerConfig)
#define GHSRV_ProtocolHook GHOTIIO_HTTP_SERVER(GHSRV_ProtocolHook)
#define GHSRV_ForwardedSyntax GHOTIIO_HTTP_SERVER(GHSRV_ForwardedSyntax)
#define GHSRV_ProxyTrust GHOTIIO_HTTP_SERVER(GHSRV_ProxyTrust)
#define GHSRV_Hsts GHOTIIO_HTTP_SERVER(GHSRV_Hsts)
#define GHSRV_ClientSource GHOTIIO_HTTP_SERVER(GHSRV_ClientSource)
#define GHSRV_ClientInfo GHOTIIO_HTTP_SERVER(GHSRV_ClientInfo)
#define GHSRV_TlsInfo GHOTIIO_HTTP_SERVER(GHSRV_TlsInfo)
#define GHSRV_Timeouts GHOTIIO_HTTP_SERVER(GHSRV_Timeouts)

/* Public functions. */
#define ghsrv_allocator_default GHOTIIO_HTTP_SERVER(ghsrv_allocator_default)
#define ghsrv_engine_abort GHOTIIO_HTTP_SERVER(ghsrv_engine_abort)
#define ghsrv_engine_close_state GHOTIIO_HTTP_SERVER(ghsrv_engine_close_state)
#define ghsrv_engine_consume GHOTIIO_HTTP_SERVER(ghsrv_engine_consume)
#define ghsrv_engine_create GHOTIIO_HTTP_SERVER(ghsrv_engine_create)
#define ghsrv_engine_destroy GHOTIIO_HTTP_SERVER(ghsrv_engine_destroy)
#define ghsrv_engine_fail GHOTIIO_HTTP_SERVER(ghsrv_engine_fail)
#define ghsrv_engine_feed GHOTIIO_HTTP_SERVER(ghsrv_engine_feed)
#define ghsrv_engine_finish GHOTIIO_HTTP_SERVER(ghsrv_engine_finish)
#define ghsrv_engine_internal_errors GHOTIIO_HTTP_SERVER(ghsrv_engine_internal_errors)
#define ghsrv_engine_kind GHOTIIO_HTTP_SERVER(ghsrv_engine_kind)
#define ghsrv_engine_next_deadline GHOTIIO_HTTP_SERVER(ghsrv_engine_next_deadline)
#define ghsrv_engine_output GHOTIIO_HTTP_SERVER(ghsrv_engine_output)
#define ghsrv_engine_output_consume GHOTIIO_HTTP_SERVER(ghsrv_engine_output_consume)
#define ghsrv_engine_request GHOTIIO_HTTP_SERVER(ghsrv_engine_request)
#define ghsrv_engine_respond GHOTIIO_HTTP_SERVER(ghsrv_engine_respond)
#define ghsrv_engine_role GHOTIIO_HTTP_SERVER(ghsrv_engine_role)
#define ghsrv_engine_send_body GHOTIIO_HTTP_SERVER(ghsrv_engine_send_body)
#define ghsrv_engine_send_trailers GHOTIIO_HTTP_SERVER(ghsrv_engine_send_trailers)
#define ghsrv_engine_set_wall_clock GHOTIIO_HTTP_SERVER(ghsrv_engine_set_wall_clock)
#define ghsrv_engine_shutdown GHOTIIO_HTTP_SERVER(ghsrv_engine_shutdown)
#define ghsrv_engine_tick GHOTIIO_HTTP_SERVER(ghsrv_engine_tick)
#define ghsrv_engine_wants_read GHOTIIO_HTTP_SERVER(ghsrv_engine_wants_read)
#define ghsrv_limits_default GHOTIIO_HTTP_SERVER(ghsrv_limits_default)
#define ghsrv_limits_validate GHOTIIO_HTTP_SERVER(ghsrv_limits_validate)
#define ghsrv_policy_agree_host GHOTIIO_HTTP_SERVER(ghsrv_policy_agree_host)
#define ghsrv_policy_authority GHOTIIO_HTTP_SERVER(ghsrv_policy_authority)
#define ghsrv_policy_check_head GHOTIIO_HTTP_SERVER(ghsrv_policy_check_head)
#define ghsrv_policy_date GHOTIIO_HTTP_SERVER(ghsrv_policy_date)
#define ghsrv_policy_hsts GHOTIIO_HTTP_SERVER(ghsrv_policy_hsts)
#define ghsrv_policy_one_length GHOTIIO_HTTP_SERVER(ghsrv_policy_one_length)
#define ghsrv_policy_response_fields GHOTIIO_HTTP_SERVER(ghsrv_policy_response_fields)
#define ghsrv_request_abort GHOTIIO_HTTP_SERVER(ghsrv_request_abort)
#define ghsrv_request_finish GHOTIIO_HTTP_SERVER(ghsrv_request_finish)
#define ghsrv_request_head GHOTIIO_HTTP_SERVER(ghsrv_request_head)
#define ghsrv_request_read GHOTIIO_HTTP_SERVER(ghsrv_request_read)
#define ghsrv_request_release GHOTIIO_HTTP_SERVER(ghsrv_request_release)
#define ghsrv_request_respond GHOTIIO_HTTP_SERVER(ghsrv_request_respond)
#define ghsrv_request_retain GHOTIIO_HTTP_SERVER(ghsrv_request_retain)
#define ghsrv_request_trailers GHOTIIO_HTTP_SERVER(ghsrv_request_trailers)
#define ghsrv_request_version GHOTIIO_HTTP_SERVER(ghsrv_request_version)
#define ghsrv_request_protocol GHOTIIO_HTTP_SERVER(ghsrv_request_protocol)
#define ghsrv_request_scheme GHOTIIO_HTTP_SERVER(ghsrv_request_scheme)
#define ghsrv_request_peer_address GHOTIIO_HTTP_SERVER(ghsrv_request_peer_address)
#define ghsrv_request_local_address GHOTIIO_HTTP_SERVER(ghsrv_request_local_address)
#define ghsrv_request_write GHOTIIO_HTTP_SERVER(ghsrv_request_write)
#define ghsrv_request_write_handover GHOTIIO_HTTP_SERVER(ghsrv_request_write_handover)
#define ghsrv_result_string GHOTIIO_HTTP_SERVER(ghsrv_result_string)
#define ghsrv_server_adopt_listener GHOTIIO_HTTP_SERVER(ghsrv_server_adopt_listener)
#define ghsrv_server_attach_loop GHOTIIO_HTTP_SERVER(ghsrv_server_attach_loop)
#define ghsrv_server_config_default GHOTIIO_HTTP_SERVER(ghsrv_server_config_default)
#define ghsrv_server_create GHOTIIO_HTTP_SERVER(ghsrv_server_create)
#define ghsrv_server_destroy GHOTIIO_HTTP_SERVER(ghsrv_server_destroy)
#define ghsrv_server_join GHOTIIO_HTTP_SERVER(ghsrv_server_join)
#define ghsrv_server_listen GHOTIIO_HTTP_SERVER(ghsrv_server_listen)
#define ghsrv_server_net GHOTIIO_HTTP_SERVER(ghsrv_server_net)
#define ghsrv_server_run_threads GHOTIIO_HTTP_SERVER(ghsrv_server_run_threads)
#define ghsrv_server_stats GHOTIIO_HTTP_SERVER(ghsrv_server_stats)
#define ghsrv_server_stop GHOTIIO_HTTP_SERVER(ghsrv_server_stop)
#define ghsrv_server_reload_tls GHOTIIO_HTTP_SERVER(ghsrv_server_reload_tls)
#define ghsrv_server_rotate_ticket_key GHOTIIO_HTTP_SERVER(ghsrv_server_rotate_ticket_key)
#define ghsrv_listener_config_default GHOTIIO_HTTP_SERVER(ghsrv_listener_config_default)
#define ghsrv_listener_config_problem GHOTIIO_HTTP_SERVER(ghsrv_listener_config_problem)
#define ghsrv_engine_set_secure GHOTIIO_HTTP_SERVER(ghsrv_engine_set_secure)
#define ghsrv_request_client GHOTIIO_HTTP_SERVER(ghsrv_request_client)
#define ghsrv_request_tls GHOTIIO_HTTP_SERVER(ghsrv_request_tls)
#define ghsrv_timeouts_default GHOTIIO_HTTP_SERVER(ghsrv_timeouts_default)
#define ghsrv_timeouts_validate GHOTIIO_HTTP_SERVER(ghsrv_timeouts_validate)
#define ghsrv_version_number GHOTIIO_HTTP_SERVER(ghsrv_version_number)
#define ghsrv_version_string GHOTIIO_HTTP_SERVER(ghsrv_version_string)

/* Internal types. */
#define GHSRV_Call GHOTIIO_HTTP_SERVER(GHSRV_Call)
#define GHSRV_Driver GHOTIIO_HTTP_SERVER(GHSRV_Driver)
#define GHSRV_DriverConfig GHOTIIO_HTTP_SERVER(GHSRV_DriverConfig)
#define GHSRV_DriverHooks GHOTIIO_HTTP_SERVER(GHSRV_DriverHooks)
#define GHSRV_CallKind GHOTIIO_HTTP_SERVER(GHSRV_CallKind)
#define GHSRV_ContentRule GHOTIIO_HTTP_SERVER(GHSRV_ContentRule)
#define GHSRV_EngineOps GHOTIIO_HTTP_SERVER(GHSRV_EngineOps)
#define GHSRV_ExchangeState GHOTIIO_HTTP_SERVER(GHSRV_ExchangeState)
#define GHSRV_ExpectAction GHOTIIO_HTTP_SERVER(GHSRV_ExpectAction)
#define GHSRV_ExpectPoint GHOTIIO_HTTP_SERVER(GHSRV_ExpectPoint)
#define GHSRV_MessageInfo GHOTIIO_HTTP_SERVER(GHSRV_MessageInfo)
#define GHSRV_Outcome GHOTIIO_HTTP_SERVER(GHSRV_Outcome)
#define GHSRV_OutcomeAction GHOTIIO_HTTP_SERVER(GHSRV_OutcomeAction)
#define GHSRV_RefusalCause GHOTIIO_HTTP_SERVER(GHSRV_RefusalCause)
#define GHSRV_SentLength GHOTIIO_HTTP_SERVER(GHSRV_SentLength)
#define GHSRV_Session GHOTIIO_HTTP_SERVER(GHSRV_Session)
#define GHSRV_SessionConfig GHOTIIO_HTTP_SERVER(GHSRV_SessionConfig)
#define GHSRV_TimeoutKind GHOTIIO_HTTP_SERVER(GHSRV_TimeoutKind)

/* Internal functions. */
#define ghsrv_call_complete GHOTIIO_HTTP_SERVER(ghsrv_call_complete)
#define ghsrv_call_deliver_read GHOTIIO_HTTP_SERVER(ghsrv_call_deliver_read)
#define ghsrv_driver_create GHOTIIO_HTTP_SERVER(ghsrv_driver_create)
#define ghsrv_driver_discard GHOTIIO_HTTP_SERVER(ghsrv_driver_discard)
#define ghsrv_engine_create_with GHOTIIO_HTTP_SERVER(ghsrv_engine_create_with)
#define ghsrv_engine_ops_for GHOTIIO_HTTP_SERVER(ghsrv_engine_ops_for)
#define ghsrv_h1_request_minor GHOTIIO_HTTP_SERVER(ghsrv_h1_request_minor)
#define ghsrv_h1_out_of_memory GHOTIIO_HTTP_SERVER(ghsrv_h1_out_of_memory)
#define ghsrv_authority_served GHOTIIO_HTTP_SERVER(ghsrv_authority_served)
#define ghsrv_origin_same GHOTIIO_HTTP_SERVER(ghsrv_origin_same)
#define ghsrv_dispatch_choose GHOTIIO_HTTP_SERVER(ghsrv_dispatch_choose)
#define ghsrv_engine_set_head_check GHOTIIO_HTTP_SERVER(ghsrv_engine_set_head_check)
#define ghsrv_engine_set_hsts GHOTIIO_HTTP_SERVER(ghsrv_engine_set_hsts)
#define ghsrv_forwarded_read GHOTIIO_HTTP_SERVER(ghsrv_forwarded_read)
#define ghsrv_forwarded_scratch_free GHOTIIO_HTTP_SERVER(ghsrv_forwarded_scratch_free)
#define ghsrv_listener_check GHOTIIO_HTTP_SERVER(ghsrv_listener_check)
#define ghsrv_listener_release GHOTIIO_HTTP_SERVER(ghsrv_listener_release)
#define ghsrv_listener_create GHOTIIO_HTTP_SERVER(ghsrv_listener_create)
#define ghsrv_listener_free GHOTIIO_HTTP_SERVER(ghsrv_listener_free)
#define ghsrv_listener_reload GHOTIIO_HTTP_SERVER(ghsrv_listener_reload)
#define ghsrv_listener_rotate GHOTIIO_HTTP_SERVER(ghsrv_listener_rotate)
#define ghsrv_session_response_cut GHOTIIO_HTTP_SERVER(ghsrv_session_response_cut)
#define ghsrv_tls_record_create GHOTIIO_HTTP_SERVER(ghsrv_tls_record_create)
#define ghsrv_tls_record_info GHOTIIO_HTTP_SERVER(ghsrv_tls_record_info)
#define ghsrv_tls_record_release GHOTIIO_HTTP_SERVER(ghsrv_tls_record_release)
#define ghsrv_tls_record_retain GHOTIIO_HTTP_SERVER(ghsrv_tls_record_retain)
#define ghsrv_h1_over_budget GHOTIIO_HTTP_SERVER(ghsrv_h1_over_budget)
#define ghsrv_request_released_unseen GHOTIIO_HTTP_SERVER(ghsrv_request_released_unseen)
#define ghsrv_request_memory_refused GHOTIIO_HTTP_SERVER(ghsrv_request_memory_refused)
#define ghsrv_request_test_refuse_posts GHOTIIO_HTTP_SERVER(ghsrv_request_test_refuse_posts)
#define ghsrv_h1_test_fault GHOTIIO_HTTP_SERVER(ghsrv_h1_test_fault)
#define ghsrv_h1_server_ops GHOTIIO_HTTP_SERVER(ghsrv_h1_server_ops)
#define ghsrv_h2_server_ops GHOTIIO_HTTP_SERVER(ghsrv_h2_server_ops)
#define ghsrv_h2_renegotiation GHOTIIO_HTTP_SERVER(ghsrv_h2_renegotiation)
#define ghsrv_h2_over_budget GHOTIIO_HTTP_SERVER(ghsrv_h2_over_budget)
#define ghsrv_h2_out_of_memory GHOTIIO_HTTP_SERVER(ghsrv_h2_out_of_memory)
#define ghsrv_h2_test_visits GHOTIIO_HTTP_SERVER(ghsrv_h2_test_visits)
#define ghsrv_h2_test_disagreements \
  GHOTIIO_HTTP_SERVER(ghsrv_h2_test_disagreements)
#define ghsrv_rate_add_sat GHOTIIO_HTTP_SERVER(ghsrv_rate_add_sat)
#define ghsrv_rate_open_window GHOTIIO_HTTP_SERVER(ghsrv_rate_open_window)
#define ghsrv_rate_progress GHOTIIO_HTTP_SERVER(ghsrv_rate_progress)
#define ghsrv_rate_restart GHOTIIO_HTTP_SERVER(ghsrv_rate_restart)
#define ghsrv_rate_roll GHOTIIO_HTTP_SERVER(ghsrv_rate_roll)
#define ghsrv_rate_set_grace GHOTIIO_HTTP_SERVER(ghsrv_rate_set_grace)
#define ghsrv_rate_stall_at GHOTIIO_HTTP_SERVER(ghsrv_rate_stall_at)
#define ghsrv_rate_start GHOTIIO_HTTP_SERVER(ghsrv_rate_start)
#define ghsrv_rate_window_end GHOTIIO_HTTP_SERVER(ghsrv_rate_window_end)
#define ghsrv_message_check_fields GHOTIIO_HTTP_SERVER(ghsrv_message_check_fields)
#define ghsrv_message_check_trailers GHOTIIO_HTTP_SERVER(ghsrv_message_check_trailers)
#define ghsrv_message_content_rule GHOTIIO_HTTP_SERVER(ghsrv_message_content_rule)
#define ghsrv_message_date GHOTIIO_HTTP_SERVER(ghsrv_message_date)
#define ghsrv_message_expect GHOTIIO_HTTP_SERVER(ghsrv_message_expect)
#define ghsrv_message_is_websocket_request GHOTIIO_HTTP_SERVER(ghsrv_message_is_websocket_request)
#define ghsrv_message_ws_handshake GHOTIIO_HTTP_SERVER(ghsrv_message_ws_handshake)
#define ghsrv_message_ws_handshake_release GHOTIIO_HTTP_SERVER(ghsrv_message_ws_handshake_release)
#define ghsrv_message_ws_deflate_default GHOTIIO_HTTP_SERVER(ghsrv_message_ws_deflate_default)
#define ghsrv_ws_create GHOTIIO_HTTP_SERVER(ghsrv_ws_create)
#define ghsrv_ws_destroy GHOTIIO_HTTP_SERVER(ghsrv_ws_destroy)
#define ghsrv_ws_feed GHOTIIO_HTTP_SERVER(ghsrv_ws_feed)
#define ghsrv_ws_pending GHOTIIO_HTTP_SERVER(ghsrv_ws_pending)
#define ghsrv_ws_wants_read GHOTIIO_HTTP_SERVER(ghsrv_ws_wants_read)
#define ghsrv_ws_has_delivery GHOTIIO_HTTP_SERVER(ghsrv_ws_has_delivery)
#define ghsrv_ws_take GHOTIIO_HTTP_SERVER(ghsrv_ws_take)
#define ghsrv_ws_output GHOTIIO_HTTP_SERVER(ghsrv_ws_output)
#define ghsrv_ws_output_consume GHOTIIO_HTTP_SERVER(ghsrv_ws_output_consume)
#define ghsrv_ws_send GHOTIIO_HTTP_SERVER(ghsrv_ws_send)
#define ghsrv_ws_room GHOTIIO_HTTP_SERVER(ghsrv_ws_room)
#define ghsrv_ws_ping GHOTIIO_HTTP_SERVER(ghsrv_ws_ping)
#define ghsrv_ws_close GHOTIIO_HTTP_SERVER(ghsrv_ws_close)
#define ghsrv_ws_tick GHOTIIO_HTTP_SERVER(ghsrv_ws_tick)
#define ghsrv_ws_next_deadline GHOTIIO_HTTP_SERVER(ghsrv_ws_next_deadline)
#define ghsrv_ws_shutdown GHOTIIO_HTTP_SERVER(ghsrv_ws_shutdown)
#define ghsrv_ws_abort GHOTIIO_HTTP_SERVER(ghsrv_ws_abort)
#define ghsrv_ws_input_ended GHOTIIO_HTTP_SERVER(ghsrv_ws_input_ended)
#define ghsrv_ws_out_of_memory GHOTIIO_HTTP_SERVER(ghsrv_ws_out_of_memory)
#define ghsrv_ws_phase GHOTIIO_HTTP_SERVER(ghsrv_ws_phase)
#define ghsrv_ws_output_size GHOTIIO_HTTP_SERVER(ghsrv_ws_output_size)
#define ghsrv_ws_in_frame GHOTIIO_HTTP_SERVER(ghsrv_ws_in_frame)
#define ghsrv_message_length_add GHOTIIO_HTTP_SERVER(ghsrv_message_length_add)
#define ghsrv_message_length_end GHOTIIO_HTTP_SERVER(ghsrv_message_length_end)
#define ghsrv_message_length_start GHOTIIO_HTTP_SERVER(ghsrv_message_length_start)
#define ghsrv_message_refusal_outcome GHOTIIO_HTTP_SERVER(ghsrv_message_refusal_outcome)
#define ghsrv_message_timeout_outcome GHOTIIO_HTTP_SERVER(ghsrv_message_timeout_outcome)
#define ghsrv_request_dispatched GHOTIIO_HTTP_SERVER(ghsrv_request_dispatched)
#define ghsrv_request_library_release GHOTIIO_HTTP_SERVER(ghsrv_request_library_release)
#define ghsrv_request_new GHOTIIO_HTTP_SERVER(ghsrv_request_new)
#define ghsrv_session_close_state GHOTIIO_HTTP_SERVER(ghsrv_session_close_state)
#define ghsrv_session_create GHOTIIO_HTTP_SERVER(ghsrv_session_create)
#define ghsrv_session_destroy GHOTIIO_HTTP_SERVER(ghsrv_session_destroy)
#define ghsrv_session_input GHOTIIO_HTTP_SERVER(ghsrv_session_input)
#define ghsrv_session_input_end GHOTIIO_HTTP_SERVER(ghsrv_session_input_end)
#define ghsrv_session_next_deadline GHOTIIO_HTTP_SERVER(ghsrv_session_next_deadline)
#define ghsrv_session_output GHOTIIO_HTTP_SERVER(ghsrv_session_output)
#define ghsrv_session_output_consume GHOTIIO_HTTP_SERVER(ghsrv_session_output_consume)
#define ghsrv_session_perform GHOTIIO_HTTP_SERVER(ghsrv_session_perform)
#define ghsrv_session_released GHOTIIO_HTTP_SERVER(ghsrv_session_released)
#define ghsrv_session_shutdown GHOTIIO_HTTP_SERVER(ghsrv_session_shutdown)
#define ghsrv_session_renegotiation \
  GHOTIIO_HTTP_SERVER(ghsrv_session_renegotiation)
#define ghsrv_session_tick GHOTIIO_HTTP_SERVER(ghsrv_session_tick)
#define ghsrv_session_wants_read GHOTIIO_HTTP_SERVER(ghsrv_session_wants_read)

/// @endcond

#endif // GHOTI_IO_GHSRV_NAMESPACE_H
