/*
 * caller preferences for the contact lookup (RFC 3841)
 *
 * This file is part of opensips, a free SIP server.
 *
 * opensips is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version
 *
 * opensips is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */

#ifndef __LIB_REG_CALLER_PREFS_H__
#define __LIB_REG_CALLER_PREFS_H__

#include "../../parser/msg_parser.h"
#include "../../modules/usrloc/ucontact.h"

/* hard limits of the static storage; a request beyond them is refused */
#define CP_MAX_PREDS  64
#define CP_MAX_TERMS  16

/* Accept-Contact + Reject-Contact values a request may carry (1..CP_MAX_PREDS);
 * RFC 3841 section 11 recommends a limit of "around 20" */
extern int reg_caller_prefs_max;

/**
 * Read the caller preferences of @msg (Accept-Contact, Reject-Contact,
 * Request-Disposition; implicit preferences when it has no explicit ones)
 * into the per-process state that reg_cp_filter() uses.
 *
 * Return: 0 on success, -1 for malformed or too many preferences
 */
int reg_cp_parse(struct sip_msg *msg);

/**
 * Apply the preferences read by reg_cp_parse() to the NULL-terminated array
 * @cts of @count contacts: contacts that do not qualify are removed, and for
 * "Request-Disposition: no-fork" only the best contact is kept.
 *
 * Return: the number of contacts left in @cts
 */
int reg_cp_filter(ucontact_t **cts, int count);

#endif /* __LIB_REG_CALLER_PREFS_H__ */
