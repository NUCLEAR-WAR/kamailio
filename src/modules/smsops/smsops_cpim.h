/*
 * Message/CPIM (RFC 3862) reading for instant messages: the message
 * headers, the IMDN headers (RFC 5438) and the content.
 *
 * Written by Abdul Karim Barbour <a(dot)barbour(at)telekom(punkt)de>
 *
 * This file is part of Kamailio, a free SIP server.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Kamailio is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * Kamailio is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
 */

#ifndef _SMSOPS_CPIM_H_
#define _SMSOPS_CPIM_H_

#include "../../core/str.h"
#include "../../core/parser/msg_parser.h"
#include "../../core/pvar.h"

/* Disposition notifications asked for (RFC 5438 7.1.1.3) */
#define SMS_CPIM_POSITIVE_DELIVERY 1
#define SMS_CPIM_NEGATIVE_DELIVERY 2
#define SMS_CPIM_DISPLAY 4
#define SMS_CPIM_PROCESSING 8

typedef struct sms_cpim
{
	str from;				 /* URI of the From header */
	str to;					 /* URI of the first To header */
	str datetime;			 /* DateTime header */
	str message_id;			 /* Message-ID of the IMDN namespace */
	str disposition;		 /* Disposition-Notification, as received */
	int notify;				 /* SMS_CPIM_... of Disposition-Notification */
	str content_type;		 /* Content-Type of the content */
	str content_disposition; /* Content-Disposition of the content */
	str encoding;			 /* Content-Transfer-Encoding of the content */
	str body;				 /* the content */
} sms_cpim_t;

/* Reads the supported fields of a Message/CPIM body. All strings point
 * into the input; MIME values may contain folding. Returns 0, or -1 for
 * malformed supported fields or exceeded local limits. This is not a full
 * validator of CPIM extension semantics or of the encapsulated content. */
int sms_cpim_parse(str *in, sms_cpim_t *c);

/* Writes in to out with & < > as XML entities. Returns the length written
 * or -1 for invalid arguments or when out is too small. The caller must
 * supply a positive capacity; no trailing NUL is written. */
int sms_cpim_xml_escape(str *in, char *out, int size);

int pv_parse_cpim_name(pv_spec_p sp, str *in);
int pv_get_cpim(struct sip_msg *msg, pv_param_t *param, pv_value_t *res);

#endif
