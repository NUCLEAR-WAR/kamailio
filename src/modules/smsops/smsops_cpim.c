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

#include "smsops_cpim.h"

/* Namespace of the IMDN headers (RFC 5438 15.3) and the default namespace
 * of Message/CPIM (RFC 3862 7.2) */
#define SMS_CPIM_NS_IMDN "urn:ietf:params:imdn"
#define SMS_CPIM_NS_CORE "urn:ietf:params:cpim-headers:"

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

static int sms_str_is(str *s, const char *lit)
{
	int n = strlen(lit);
	return s->len == n && memcmp(s->s, lit, n) == 0;
}

static void sms_str_trim(str *s)
{
	while(s->len > 0 && (s->s[0] == ' ' || s->s[0] == '\t')) {
		s->s++;
		s->len--;
	}
	while(s->len > 0
			&& (s->s[s->len - 1] == ' ' || s->s[s->len - 1] == '\t'
					|| s->s[s->len - 1] == '\r'))
		s->len--;
}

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

	if(colon == NULL || colon == line->s)
		return -1;
	name->s = line->s;
	name->len = (int)(colon - line->s);
	value->s = colon + 1;
	value->len = line->len - name->len - 1;
	sms_str_trim(value);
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
	int flags = 0, i = 0;
	str token;

	while(i < value->len) {
		token.s = value->s + i;
		while(i < value->len && value->s[i] != ',')
			i++;
		token.len = (int)(value->s + i - token.s);
		i++;
		if(memchr(token.s, ';', token.len))
			token.len =
					(int)((char *)memchr(token.s, ';', token.len) - token.s);
		sms_str_trim(&token);
		if(sms_str_is(&token, "positive-delivery"))
			flags |= SMS_CPIM_POSITIVE_DELIVERY;
		else if(sms_str_is(&token, "negative-delivery"))
			flags |= SMS_CPIM_NEGATIVE_DELIVERY;
		else if(sms_str_is(&token, "display"))
			flags |= SMS_CPIM_DISPLAY;
		else if(sms_str_is(&token, "processing"))
			flags |= SMS_CPIM_PROCESSING;
	}
	return flags;
}

int sms_cpim_parse(str *in, sms_cpim_t *c)
{
	str prefix[SMS_CPIM_MAX_NS], uri[SMS_CPIM_MAX_NS];
	str line, name, value, ns, local;
	str core = {SMS_CPIM_NS_CORE, sizeof(SMS_CPIM_NS_CORE) - 1};
	int pos = 0, count = 0, headers = 0, i;
	char *dot;

	memset(c, 0, sizeof(sms_cpim_t));
	if(in == NULL || in->s == NULL || in->len <= 0)
		return -1;

	/* Message headers, up to the empty line (RFC 3862 2.2) */
	while(1) {
		if(!sms_cpim_line(in, &pos, &line))
			return -1;
		if(line.len == 0)
			break;
		if(sms_cpim_header(&line, &name, &value) < 0)
			return -1;
		headers++;
		/* The namespace of the header name (RFC 3862 3.4): that of its
		 * prefix, declared by an NS header before, else the default one */
		ns = core;
		local = name;
		dot = memchr(name.s, '.', name.len);
		if(dot != NULL) {
			local.s = dot + 1;
			local.len = name.len - (int)(dot + 1 - name.s);
			ns.s = NULL;
			ns.len = 0;
			for(i = count - 1; i >= 0; i--) {
				if(prefix[i].len == (int)(dot - name.s)
						&& memcmp(prefix[i].s, name.s, prefix[i].len) == 0) {
					ns = uri[i];
					break;
				}
			}
		}
		if(sms_str_is(&ns, SMS_CPIM_NS_CORE)) {
			if(sms_str_is(&local, "NS")) {
				/* "NS: [ prefix ] <URI>"; without a prefix the default
				 * namespace of the headers that follow */
				str u;
				sms_cpim_uri(&value, &u);
				if(u.s == NULL)
					continue;
				value.len = (int)(u.s - 1 - value.s);
				sms_str_trim(&value);
				if(value.len == 0) {
					core = u;
				} else if(count < SMS_CPIM_MAX_NS) {
					prefix[count] = value;
					uri[count] = u;
					count++;
				}
			} else if(sms_str_is(&local, "From")) {
				if(c->from.s == NULL)
					sms_cpim_uri(&value, &c->from);
			} else if(sms_str_is(&local, "To")) {
				if(c->to.s == NULL)
					sms_cpim_uri(&value, &c->to);
			} else if(sms_str_is(&local, "DateTime")) {
				c->datetime = value;
			}
		}
		if(sms_str_is(&ns, SMS_CPIM_NS_IMDN)) {
			if(sms_str_is(&local, "Message-ID")) {
				c->message_id = value;
			} else if(sms_str_is(&local, "Disposition-Notification")) {
				c->disposition = value;
				c->notify = sms_cpim_notify(&value);
			}
		}
	}
	if(headers == 0)
		return -1;

	/* The content: MIME headers, an empty line, the body (RFC 3862 2.4) */
	while(1) {
		if(!sms_cpim_line(in, &pos, &line))
			return -1;
		if(line.len == 0)
			break;
		if(line.s[0] == ' ' || line.s[0] == '\t')
			continue; /* continuation of the header before */
		if(sms_cpim_header(&line, &name, &value) < 0)
			return -1;
		if(name.len == 12 && strncasecmp(name.s, "Content-Type", 12) == 0)
			c->content_type = value;
		else if(name.len == 19
				&& strncasecmp(name.s, "Content-Disposition", 19) == 0)
			c->content_disposition = value;
		else if(name.len == 25
				&& strncasecmp(name.s, "Content-Transfer-Encoding", 25) == 0)
			c->encoding = value;
	}
	/* RFC 3862 2.4: the content headers include at least Content-Type */
	if(c->content_type.s == NULL)
		return -1;
	c->body.s = in->s + pos;
	c->body.len = in->len - pos;
	return 0;
}

int sms_cpim_xml_escape(str *in, char *out, int size)
{
	int i, n = 0;
	const char *rep;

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
			if(n + l > size)
				return -1;
			memcpy(out + n, rep, l);
			n += l;
		} else {
			if(n + 1 > size)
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
		const char *name;
		int id;
	} names[] = {{"from", SMS_CPIM_FROM}, {"to", SMS_CPIM_TO},
			{"datetime", SMS_CPIM_DATETIME},
			{"message_id", SMS_CPIM_MESSAGE_ID},
			{"message_id_xml", SMS_CPIM_MESSAGE_ID_XML},
			{"disposition", SMS_CPIM_DISPOSITION}, {"notify", SMS_CPIM_NOTIFY},
			{"content_type", SMS_CPIM_CONTENT_TYPE},
			{"content_disposition", SMS_CPIM_CONTENT_DISPOSITION},
			{"encoding", SMS_CPIM_ENCODING}, {"body", SMS_CPIM_BODY},
			{NULL, 0}};
	int i;

	if(sp == NULL || in == NULL || in->len <= 0)
		return -1;
	for(i = 0; names[i].name; i++) {
		if(in->len == (int)strlen(names[i].name)
				&& strncmp(in->s, names[i].name, in->len) == 0) {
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
 * body is no Message/CPIM or does not have the header. */
int pv_get_cpim(struct sip_msg *msg, pv_param_t *param, pv_value_t *res)
{
	static char escaped[1024];
	sms_cpim_t c;
	str body, *val = NULL;
	int n;

	if(msg == NULL || param == NULL)
		return -1;
	body.s = get_body(msg);
	if(body.s == NULL || msg->content_length == NULL)
		return pv_get_null(msg, param, res);
	body.len = get_content_length(msg);
	if(body.len <= 0 || body.s + body.len > msg->buf + msg->len
			|| sms_cpim_parse(&body, &c) < 0)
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
			n = sms_cpim_xml_escape(&c.message_id, escaped, sizeof(escaped));
			if(n < 0)
				return pv_get_null(msg, param, res);
			body.s = escaped;
			body.len = n;
			return pv_get_strval(msg, param, res, &body);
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
	return pv_get_strval(msg, param, res, val);
}
