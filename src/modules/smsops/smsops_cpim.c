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

#include <string.h>
#include <strings.h>

#include "../../core/dprint.h"
#include "../../core/parser/msg_parser.h"
#include "../../core/parser/parse_content.h"
#include "../../core/pvar.h"
#include "../../core/pvapi.h"
#include "../../core/trim.h"
#include "../../core/ut.h"

#include "smsops_cpim.h"

/* Namespace of the IMDN headers (RFC 5438 15.3) and the default namespace
 * of Message/CPIM (RFC 3862 7.2) */
#define SMS_CPIM_NS_IMDN "urn:ietf:params:imdn"
#define SMS_CPIM_NS_CORE "urn:ietf:params:cpim-headers:"

/* Local storage limit, not a limit imposed by RFC 3862. Refuse overflow
 * rather than returning a partially interpreted message. */
#define SMS_CPIM_MAX_NS 8

enum SMS_CPIM_PV
{
	SMS_CPIM_FROM,
	SMS_CPIM_TO,
	SMS_CPIM_DATETIME,
	SMS_CPIM_MESSAGE_ID,
	SMS_CPIM_MESSAGE_ID_XML,
	SMS_CPIM_DISPOSITION,
	SMS_CPIM_NOTIFY,
	SMS_CPIM_CONTENT_TYPE,
	SMS_CPIM_CONTENT_DISPOSITION,
	SMS_CPIM_ENCODING,
	SMS_CPIM_BODY
};

/* The next line of in from *pos, without its line end (CR LF; a single LF
 * is taken too). Returns 0 when there is no further line. */
static int sms_cpim_line(str *in, int *pos, str *line)
{
	int i = *pos;

	if(i >= in->len)
		return 0;
	line->s = in->s + i;
	while(i < in->len && in->s[i] != '\n')
		i++;
	line->len = (int)(in->s + i - line->s);
	if(line->len > 0 && line->s[line->len - 1] == '\r')
		line->len--;
	*pos = (i < in->len) ? i + 1 : i;
	return 1;
}

/* "Name: value" (RFC 3862 3) */
static int sms_cpim_header(str *line, str *name, str *value)
{
	char *colon = memchr(line->s, ':', line->len);

	if(colon == NULL || colon == line->s
			|| memchr(line->s, '\0', line->len) != NULL)
		return -1;
	name->s = line->s;
	name->len = (int)(colon - line->s);
	value->s = colon + 1;
	value->len = line->len - name->len - 1;
	trim(value);
	return 0;
}

/* The URI of "[ Formal-name ] <URI>" (RFC 3862 4.1) */
static void sms_cpim_uri(str *value, str *uri)
{
	int end = value->len - 1, start;

	uri->s = NULL;
	uri->len = 0;
	while(end >= 0 && value->s[end] != '>')
		end--;
	start = end - 1;
	while(start >= 0 && value->s[start] != '<')
		start--;
	if(start < 0)
		return;
	uri->s = value->s + start + 1;
	uri->len = end - start - 1;
}

/* The notifications a Disposition-Notification value asks for: values
 * separated by commas, each with optional parameters (RFC 5438 10) */
static int sms_cpim_notify(str *value)
{
	static str positive_delivery = str_init("positive-delivery"),
			   negative_delivery = str_init("negative-delivery"),
			   display = str_init("display"),
			   processing = str_init("processing");
	int flags = 0, i = 0, quoted;
	str token;
	char *semi;

	while(i < value->len) {
		token.s = value->s + i;
		quoted = 0;
		/* RFC 5438 10 permits RFC 3862 extension parameters. A comma
		 * inside a quoted String is not a request separator. The core
		 * find_not_quoted() does not handle an escaped backslash before
		 * a closing quote, so consume CPIM escape pairs explicitly. */
		while(i < value->len) {
			if(value->s[i] == '\\') {
				if(++i == value->len)
					return -1;
			} else if(value->s[i] == '"') {
				quoted = !quoted;
			} else if(!quoted && value->s[i] == ',') {
				break;
			}
			i++;
		}
		if(quoted)
			return -1;
		token.len = (int)(value->s + i - token.s);
		if(i < value->len)
			i++;
		semi = memchr(token.s, ';', token.len);
		if(semi != NULL)
			token.len = (int)(semi - token.s);
		trim(&token);
		/* RFC 5438 10: map each requested IMDN disposition to its flag.
		 * Tokens are case sensitive. OR the flags because several
		 * dispositions may be requested in the same header. */
		if(str_strcmp(&token, &positive_delivery) == 0)
			flags |= SMS_CPIM_POSITIVE_DELIVERY;
		else if(str_strcmp(&token, &negative_delivery) == 0)
			flags |= SMS_CPIM_NEGATIVE_DELIVERY;
		else if(str_strcmp(&token, &display) == 0)
			flags |= SMS_CPIM_DISPLAY;
		else if(str_strcmp(&token, &processing) == 0)
			flags |= SMS_CPIM_PROCESSING;
	}
	return flags;
}

int sms_cpim_parse(str *in, sms_cpim_t *c)
{
	str prefix[SMS_CPIM_MAX_NS], uri[SMS_CPIM_MAX_NS];
	str line, name, value, ns, local;
	str cpim_ns = str_init(SMS_CPIM_NS_CORE);
	str imdn_ns = str_init(SMS_CPIM_NS_IMDN);
	str core = cpim_ns;
	static str ns_header = str_init("NS"), from_header = str_init("From"),
			   to_header = str_init("To"), date_header = str_init("DateTime"),
			   id_header = str_init("Message-ID"),
			   notify_header = str_init("Disposition-Notification"),
			   type_header = str_init("Content-Type"),
			   disposition_header = str_init("Content-Disposition"),
			   encoding_header = str_init("Content-Transfer-Encoding");
	str *field = NULL;
	int pos = 0, count = 0, headers = 0, i;
	char *dot;

	if(c == NULL)
		return -1;
	memset(c, 0, sizeof(sms_cpim_t));
	if(in == NULL || in->s == NULL || in->len <= 0) {
		LM_DBG("empty or invalid CPIM input\n");
		return -1;
	}

	/* Message headers, up to the empty line (RFC 3862 2.2) */
	while(1) {
		if(!sms_cpim_line(in, &pos, &line)) {
			LM_DBG("CPIM header block has no terminating empty line\n");
			return -1;
		}
		if(line.len == 0)
			break;
		if(sms_cpim_header(&line, &name, &value) < 0) {
			LM_DBG("malformed CPIM header at offset %d\n", pos);
			return -1;
		}
		headers++;
		/* The namespace of the header name (RFC 3862 3.4): that of its
		 * prefix, declared by an NS header before, else the default one */
		ns = core;
		local = name;
		dot = memchr(name.s, '.', name.len);
		if(dot != NULL) {
			str wanted_prefix = {name.s, (int)(dot - name.s)};
			local.s = dot + 1;
			local.len = name.len - (int)(dot + 1 - name.s);
			ns.s = NULL;
			ns.len = 0;
			for(i = count - 1; i >= 0; i--) {
				if(str_strcmp(&prefix[i], &wanted_prefix) == 0) {
					ns = uri[i];
					break;
				}
			}
		}
		if(ns.s != NULL && str_strcmp(&ns, &cpim_ns) == 0) {
			if(str_strcmp(&local, &ns_header) == 0) {
				/* "NS: [ prefix ] <URI>"; without a prefix the default
				 * namespace of the headers that follow */
				str u;
				sms_cpim_uri(&value, &u);
				if(u.s == NULL || u.len == 0) {
					LM_DBG("CPIM namespace declaration has no URI\n");
					return -1;
				}
				value.len = (int)(u.s - 1 - value.s);
				trim(&value);
				if(value.len == 0) {
					core = u;
				} else {
					for(i = 0; i < count; i++) {
						if(str_strcmp(&prefix[i], &value) == 0)
							break;
					}
					if(i == SMS_CPIM_MAX_NS) {
						LM_DBG("CPIM namespace limit %d exceeded\n",
								SMS_CPIM_MAX_NS);
						return -1;
					}
					prefix[i] = value;
					uri[i] = u;
					if(i == count)
						count++;
				}
			} else if(str_strcmp(&local, &from_header) == 0) {
				if(c->from.s == NULL)
					sms_cpim_uri(&value, &c->from);
			} else if(str_strcmp(&local, &to_header) == 0) {
				if(c->to.s == NULL)
					sms_cpim_uri(&value, &c->to);
			} else if(str_strcmp(&local, &date_header) == 0) {
				c->datetime = value;
			}
		}
		if(ns.s != NULL && str_strcmp(&ns, &imdn_ns) == 0) {
			if(str_strcmp(&local, &id_header) == 0) {
				if(value.len == 0) {
					LM_DBG("empty CPIM IMDN Message-ID\n");
					return -1;
				}
				c->message_id = value;
			} else if(str_strcmp(&local, &notify_header) == 0) {
				c->disposition = value;
				c->notify = sms_cpim_notify(&value);
				if(c->notify < 0) {
					LM_DBG("invalid quoting in CPIM "
						   "Disposition-Notification\n");
					return -1;
				}
			}
		}
	}
	if(headers == 0) {
		LM_DBG("CPIM message header block is empty\n");
		return -1;
	}

	/* RFC 3862 2.4 uses standard MIME for this block, unlike the
	 * single-line CPIM message headers. Keep continuation lines in the
	 * input slice; the PV getter unfolds selected MIME values. */
	headers = 0;
	while(1) {
		if(!sms_cpim_line(in, &pos, &line)) {
			LM_DBG("CPIM content headers have no terminating empty line\n");
			return -1;
		}
		if(line.len == 0)
			break;
		if(line.s[0] == ' ' || line.s[0] == '\t') {
			if(memchr(line.s, '\0', line.len) != NULL) {
				LM_DBG("NUL in CPIM MIME continuation\n");
				return -1;
			}
			if(headers == 0) {
				LM_DBG("CPIM MIME continuation has no preceding header\n");
				return -1;
			}
			if(field != NULL)
				field->len = (int)(line.s + line.len - field->s);
			continue;
		}
		if(sms_cpim_header(&line, &name, &value) < 0) {
			LM_DBG("malformed CPIM content header at offset %d\n", pos);
			return -1;
		}
		headers++;
		field = NULL;
		/* MIME field names, unlike CPIM field names, ignore case. */
		if(str_strcasecmp(&name, &type_header) == 0)
			field = &c->content_type;
		else if(str_strcasecmp(&name, &disposition_header) == 0)
			field = &c->content_disposition;
		else if(str_strcasecmp(&name, &encoding_header) == 0)
			field = &c->encoding;
		if(field != NULL) {
			if(field->s != NULL) {
				LM_DBG("duplicate CPIM MIME field [%.*s]\n", name.len, name.s);
				return -1;
			}
			*field = value;
		}
	}
	trim(&c->content_type);
	trim(&c->content_disposition);
	trim(&c->encoding);
	/* RFC 3862 2.4 requires Content-Type. Its value cannot be empty. */
	if(c->content_type.len == 0) {
		LM_DBG("CPIM content has no non-empty Content-Type\n");
		return -1;
	}
	c->body.s = in->s + pos;
	c->body.len = in->len - pos;
	return 0;
}

int sms_cpim_xml_escape(str *in, char *out, int size)
{
	int i, n = 0;
	const char *rep;

	if(in == NULL || in->s == NULL || in->len < 0 || out == NULL || size <= 0)
		return -1;
	for(i = 0; i < in->len; i++) {
		switch(in->s[i]) {
			case '&':
				rep = "&amp;";
				break;
			case '<':
				rep = "&lt;";
				break;
			case '>':
				rep = "&gt;";
				break;
			default:
				rep = NULL;
		}
		if(rep) {
			int l = strlen(rep);
			if(l > size - n)
				return -1;
			memcpy(out + n, rep, l);
			n += l;
		} else {
			if(n == size)
				return -1;
			out[n++] = in->s[i];
		}
	}
	return n;
}

int pv_parse_cpim_name(pv_spec_p sp, str *in)
{
	static const struct
	{
		str name;
		int id;
	} names[] = {{str_init("from"), SMS_CPIM_FROM},
			{str_init("to"), SMS_CPIM_TO},
			{str_init("datetime"), SMS_CPIM_DATETIME},
			{str_init("message_id"), SMS_CPIM_MESSAGE_ID},
			{str_init("message_id_xml"), SMS_CPIM_MESSAGE_ID_XML},
			{str_init("disposition"), SMS_CPIM_DISPOSITION},
			{str_init("notify"), SMS_CPIM_NOTIFY},
			{str_init("content_type"), SMS_CPIM_CONTENT_TYPE},
			{str_init("content_disposition"), SMS_CPIM_CONTENT_DISPOSITION},
			{str_init("encoding"), SMS_CPIM_ENCODING},
			{str_init("body"), SMS_CPIM_BODY}, {STR_NULL, 0}};
	int i;

	if(sp == NULL || in == NULL || in->s == NULL || in->len <= 0)
		return -1;
	for(i = 0; names[i].name.s; i++) {
		if(str_strcmp(in, &names[i].name) == 0) {
			sp->pvp.pvn.type = PV_NAME_INTSTR;
			sp->pvp.pvn.u.isname.type = 0;
			sp->pvp.pvn.u.isname.name.n = names[i].id;
			return 0;
		}
	}
	LM_ERR("unknown $cpim name %.*s\n", in->len, in->s);
	return -1;
}

/* $cpim(name): the Message/CPIM body of the SIP message. Null when the
 * body cannot be read as Message/CPIM or does not have the header. */
int pv_get_cpim(struct sip_msg *msg, pv_param_t *param, pv_value_t *res)
{
	sms_cpim_t c;
	str body, result, *val = NULL;
	int n, i;

	if(msg == NULL || param == NULL)
		return -1;
	if(parse_content_type_hdr(msg) <= 0
			|| get_content_type(msg) != MIMETYPE(MESSAGE, CPIM))
		return pv_get_null(msg, param, res);
	/* The core bounds the body by Content-Length when present, or by
	 * the datagram boundary without it (RFC 3261 18.3). Stream framing
	 * is handled by the transport layer. */
	if(get_body_str(msg, &body) < 0 || body.len <= 0) {
		LM_DBG("CPIM body is empty or unavailable\n");
		return pv_get_null(msg, param, res);
	}
	if(sms_cpim_parse(&body, &c) < 0)
		return pv_get_null(msg, param, res);

	switch(param->pvn.u.isname.name.n) {
		case SMS_CPIM_FROM:
			val = &c.from;
			break;
		case SMS_CPIM_TO:
			val = &c.to;
			break;
		case SMS_CPIM_DATETIME:
			val = &c.datetime;
			break;
		case SMS_CPIM_MESSAGE_ID:
			val = &c.message_id;
			break;
		case SMS_CPIM_MESSAGE_ID_XML:
			if(c.message_id.s == NULL)
				return pv_get_null(msg, param, res);
			result.s = pv_get_buffer();
			result.len = pv_get_buffer_size();
			n = sms_cpim_xml_escape(&c.message_id, result.s, result.len - 1);
			if(n < 0) {
				LM_DBG("CPIM escaped Message-ID exceeds PV buffer size %d\n",
						result.len);
				return pv_get_null(msg, param, res);
			}
			result.len = n;
			result.s[n] = '\0';
			return pv_get_strval(msg, param, res, &result);
		case SMS_CPIM_DISPOSITION:
			val = &c.disposition;
			break;
		case SMS_CPIM_NOTIFY:
			return pv_get_sintval(msg, param, res, c.notify);
		case SMS_CPIM_CONTENT_TYPE:
			val = &c.content_type;
			break;
		case SMS_CPIM_CONTENT_DISPOSITION:
			val = &c.content_disposition;
			break;
		case SMS_CPIM_ENCODING:
			val = &c.encoding;
			break;
		case SMS_CPIM_BODY:
			val = &c.body;
			break;
		default:
			return pv_get_null(msg, param, res);
	}
	if(val->s == NULL)
		return pv_get_null(msg, param, res);
	if(param->pvn.u.isname.name.n >= SMS_CPIM_CONTENT_TYPE
			&& param->pvn.u.isname.name.n <= SMS_CPIM_ENCODING
			&& memchr(val->s, '\n', val->len) != NULL) {
		/* Unfold only MIME values, never the encapsulated body. Use the
		 * core's rotating PV storage so other CPIM values stay intact. */
		result.s = pv_get_buffer();
		result.len = pv_get_buffer_size();
		n = 0;
		for(i = 0; i < val->len; i++) {
			if(val->s[i] == '\r' || val->s[i] == '\n')
				continue;
			if(n >= result.len - 1) {
				LM_DBG("CPIM unfolded MIME field exceeds PV buffer size %d\n",
						result.len);
				return pv_get_null(msg, param, res);
			}
			result.s[n++] = val->s[i];
		}
		result.s[n] = '\0';
		result.len = n;
		return pv_get_strval(msg, param, res, &result);
	}
	return pv_get_strval(msg, param, res, val);
}
