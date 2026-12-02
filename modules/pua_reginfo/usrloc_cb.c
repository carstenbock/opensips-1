/*
 * pua_reginfo module - Presence-User-Agent Handling of reg events
 *
 * Copyright (C) 2011, 2023 Carsten Bock, carsten@ng-voice.com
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301  USA
 */
#include "usrloc_cb.h"
#include "pua_reginfo.h"
#include "../../lib/str_buffer.h"
#include <libxml/parser.h>
#include "../pua/pua.h"
#include "../presence/bind_presence.h"
#include "../../qvalue.h"
#include "../../lib/csv.h"
#include "../../trim.h"
#include "../../script_cb.h"
#include "../../ipc.h"
#include "../../pt.h"
#include "../../reactor_proc.h"
#include "../../mem/shm_mem.h"

/*
Contact: <sip:carsten@10.157.87.36:44733;transport=udp>;expires=600000;+g.oma.sip-im;language="en,fr";+g.3gpp.smsip;+g.oma.sip-im.large-message;audio;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-application.ims.iari.gsma-vs";+g.3gpp.cs-voice.
Call-ID: 9ad9f89f-164d-bb86-1072-52e7e9eb5025.
*/

/*<?xml version="1.0"?>
<reginfo xmlns="urn:ietf:params:xml:ns:reginfo" version="0" state="full">
.<registration aor="sip:carsten@ng-voice.com" id="0xb33fa860" state="active">
..<contact id="0xb33fa994.0" state="active" event="registered" expires="3600">
...<uri>sip:carsten@10.157.87.36:43582;transport=udp</uri>
...<unknown-param name="+g.3gpp.cs-voice"></unknown-param>
...<unknown-param name="+g.3gpp.icsi-ref">urn0X0.0041FB74E7B54P-1022urn-70X0P+03gpp-application.ims.iari.gsma-vs</unknown-param>
...<unknown-param name="audio"></unknown-param>
...<unknown-param name="+g.oma.sip-im.large-message"></unknown-param>
...<unknown-param name="+g.3gpp.smsip"></unknown-param>
...<unknown-param name="language">en,fr</unknown-param>
...<unknown-param name="+g.oma.sip-im"></unknown-param>
...<unknown-param name="expires">600000</unknown-param>
..</contact>
.</registration>
</reginfo> */

/** Formats ::str string for use in printf-like functions.
 * This is a macro that prepares a ::str string for use in functions which 
 * use printf-like formatting strings. This macro is necessary  because 
 * ::str strings do not have to be zero-terminated and thus it is necessary 
 * to provide printf-like functions with the number of characters in the 
 * string manually. Here is an example how to use the macro: 
 * \code printf("%.*s\n", STR_FMT(var));\endcode Note well that the correct 
 * sequence in the formatting string is %.*, see the man page of printf for 
 * more details.
 */
#define STR_FMT(_pstr_)	\
  ((_pstr_ != (str *)0) ? (_pstr_)->len : 0), \
  ((_pstr_ != (str *)0) ? (_pstr_)->s : "")

static int _pua_reginfo_self_op = 0;
static int reginfo_deferred = 0;
static void flush_removed(void);
static void drop_touched(void);
static int reginfo_publish_aor(str *aor);

int w_reginfo_defer(struct sip_msg *msg)
{
	reginfo_deferred = 1;
	return 1;
}

/* A request that set the flag and never reached reginfo_update() must not
 * hold back the publishes of the next one in this process. The removals it
 * held back are published now, late rather than never. Runs before and
 * after every request script. */
int reginfo_clear_defer(struct sip_msg *msg, void *param)
{
	reginfo_deferred = 0;
	flush_removed();
	drop_touched();
	return SCB_RUN_ALL;
}

static pres_ev_t *reginfo_event = NULL;

void pua_reginfo_update_self_op(int v)
{
	_pua_reginfo_self_op = v;
}

static pres_ev_t *get_reginfo_event(void)
{
	event_t ev;

	if (reginfo_event == NULL) {
		/* now search it back as we need the internal event structure */
		memset(&ev, 0, sizeof(event_t));
		ev.parsed = EVENT_REG;
		ev.text.s = "reg";
		ev.text.len = 3;
		reginfo_event = pres.search_event( &ev );
		if (reginfo_event==NULL)
			LM_CRIT("BUG: failed to get back the registered REG-INFO event!\n");
	}
	return reginfo_event;
}

/* The presentity update sends the NOTIFYs, and their local_route may call
 * lookup(), which locks the usrloc record. The usrloc callbacks and
 * reginfo_update() run with that record already locked, so the update is
 * handed to the notifier process, which runs the updates of this node one
 * at a time, in order. process_no of the notifier, -1 until it runs. */
static int *notifier_proc_no = NULL;

struct reginfo_pres_job {
	str user;
	str domain;
	str etag;
	str body;
	time_t expires;
	time_t received_time;
	short etag_new;
	short old_etag;
};

static void reginfo_pres_job_run(int sender, void *param)
{
	struct reginfo_pres_job *job = (struct reginfo_pres_job *)param;
	presentity_t presentity;

	memset(&presentity, 0, sizeof(presentity_t));
	presentity.user = job->user;
	presentity.domain = job->domain;
	presentity.event = get_reginfo_event();
	presentity.new_etag = job->etag;
	if (job->old_etag)
		presentity.old_etag = job->etag;
	presentity.etag_new = job->etag_new;
	presentity.expires = job->expires;
	presentity.received_time = job->received_time;
	presentity.body = job->body;

	if (presentity.event && pres.update_presentity(&presentity) < 0)
		LM_ERR("when updating presentity %.*s@%.*s\n",
			job->user.len, job->user.s, job->domain.len, job->domain.s);
	shm_free(job);
}

static int reginfo_update_presentity(presentity_t *p)
{
	struct reginfo_pres_job *job;
	char *s;

	/* Before the notifier runs (startup) and in the notifier itself, no
	 * usrloc record is locked by the caller. */
	if (*notifier_proc_no < 0 || *notifier_proc_no == process_no)
		return pres.update_presentity(p);

	job = shm_malloc(sizeof *job + p->user.len + p->domain.len
			+ p->new_etag.len + p->body.len);
	if (!job) {
		LM_ERR("no more shm memory\n");
		return -1;
	}
	s = (char *)(job + 1);
	job->user.s = s;
	job->user.len = p->user.len;
	memcpy(s, p->user.s, p->user.len);
	s += p->user.len;
	job->domain.s = s;
	job->domain.len = p->domain.len;
	memcpy(s, p->domain.s, p->domain.len);
	s += p->domain.len;
	job->etag.s = s;
	job->etag.len = p->new_etag.len;
	memcpy(s, p->new_etag.s, p->new_etag.len);
	s += p->new_etag.len;
	job->body.s = s;
	job->body.len = p->body.len;
	memcpy(s, p->body.s, p->body.len);
	job->expires = p->expires;
	job->received_time = p->received_time;
	job->etag_new = p->etag_new;
	job->old_etag = p->old_etag.len > 0;

	if (ipc_send_rpc(*notifier_proc_no, reginfo_pres_job_run, job) < 0) {
		LM_ERR("failed to hand the presentity update to the notifier\n");
		shm_free(job);
		return -1;
	}
	return 0;
}

int reginfo_notifier_init(void)
{
	notifier_proc_no = shm_malloc(sizeof *notifier_proc_no);
	if (!notifier_proc_no) {
		LM_ERR("no more shm memory\n");
		return -1;
	}
	*notifier_proc_no = -1;
	return 0;
}

void reginfo_notifier_loop(int rank)
{
	if (reactor_proc_init("reginfo notifier") < 0) {
		LM_ERR("failed to init the reginfo notifier reactor\n");
		return;
	}
	*notifier_proc_no = process_no;
	reactor_proc_loop();
}

#define VERSION_HOLDER "00000000000"


static str xml_start = str_init("<?xml version=\"1.0\"?>\n");

static str r_full = str_init("full");
static str r_reginfo_s = str_init(
		"<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" version=\"%s\" "
		"state=\"%.*s\">\n"); // before 74 but calculated 76
/* RFC 5628 §5. The gr namespace is declared only when a contact carries a GRUU. */
static str r_reginfo_s_gr = str_init(
		"<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" "
		"xmlns:gr=\"urn:ietf:params:xml:ns:gruuinfo\" version=\"%s\" "
		"state=\"%.*s\">\n");
static str r_reginfo_e = str_init("</reginfo>\n");

static str r_active = str_init("active");
static str r_terminated = str_init("terminated");
static str registration_s = str_init(
		"\t<registration aor=\"%.*s\" id=\"%p.%d\" state=\"%.*s\">\n");
static str registration_e = str_init("\t</registration>\n");

//richard: we only use reg unreg refrsh and expire
static str r_registered = str_init("registered");
static str r_refreshed = str_init("refreshed");
static str r_expired = str_init("expired");
static str r_unregistered = str_init("unregistered");
/* Network-initiated deregistration (TS 24.229 5.4.1.5): "deactivated" when
 * the S-CSCF expects the UE to register again, "rejected" when it does not.
 * The script chooses with reginfo_removal_event() before it removes the
 * contacts and sets it back afterwards (helm KI-372). */
static str r_deactivated = str_init("deactivated");
static str r_rejected = str_init("rejected");
static str *removal_event = &r_unregistered;

int w_reginfo_removal_event(struct sip_msg *msg, str *event)
{
	if(event == NULL || event->len == 0 || str_match(event, &r_unregistered)) {
		removal_event = &r_unregistered;
	} else if(str_match(event, &r_deactivated)) {
		removal_event = &r_deactivated;
	} else if(str_match(event, &r_rejected)) {
		removal_event = &r_rejected;
	} else {
		LM_ERR("unknown event '%.*s' for a removed contact\n",
				event->len, event->s);
		return -1;
	}
	return 1;
}
static str contact_s =
		str_init("\t\t<contact id=\"%p.%d\" state=\"%.*s\" event=\"%.*s\" "
						"expires=\"%d\" callid=\"%.*s\">\n");

static str contact_s_q =
		str_init("\t\t<contact id=\"%p.%d\" state=\"%.*s\" "
						"event=\"%.*s\" expires=\"%d\" q=\"%.3f\" callid=\"%.*s\">\n");
static str contact_e = str_init("\t\t</contact>\n");		// 13, but 14

static str uri_s = str_init("\t\t\t<uri>");
static str uri_e = str_init("</uri>\n");

static str unknown_param_open = str_init("\t\t\t<unknown-param name=\"");
static str unknown_param_mid = str_init("\">");
static str unknown_param_close = str_init("</unknown-param>\n");
static str unknown_param_empty_end = str_init("\"></unknown-param>\n");

static str gr_pub_open = str_init("\t\t\t<gr:pub-gruu uri=\"");
static str gr_temp_open = str_init("\t\t\t<gr:temp-gruu uri=\"");
static str gr_close = str_init("\"/>\n");
static str gr_first_cseq = str_init("\" first-cseq=\"%d\"/>\n");

/* RFC 3840 media feature tags. Prefixed tags (+g.3gpp.*, +sip.instance, ...)
 * are recognised by the leading '+', so they are not listed here. */
static str media_feature_tags[] = {
	str_init("actor"),
	str_init("application"),
	str_init("audio"),
	str_init("automata"),
	str_init("class"),
	str_init("control"),
	str_init("data"),
	str_init("description"),
	str_init("duplex"),
	str_init("events"),
	str_init("extensions"),
	str_init("isfocus"),
	str_init("language"),
	str_init("methods"),
	str_init("mobility"),
	str_init("priority"),
	str_init("schemes"),
	str_init("sip.byeless"),
	str_init("sip.ice"),
	str_init("sip.rendering"),
	str_init("text"),
	str_init("type"),
	str_init("video"),
	{NULL, 0},
};

static int param_name_eq(const str *name, const char *lit, int len)
{
	return name->len == len && strncasecmp(name->s, lit, len) == 0;
}

/* q and expires are attributes of <contact>. pub-gruu and temp-gruu are
 * RFC 5628 elements. Everything else that is an RFC 3840 feature tag is an
 * <unknown-param> (TS 24.229 §5.4.1.2.2F, RFC 3680). */
static int is_feature_tag(const str *name)
{
	str *tag;

	if(name->len <= 0 || name->s == NULL)
		return 0;
	if(param_name_eq(name, "q", 1) || param_name_eq(name, "expires", 7)
			|| param_name_eq(name, "pub-gruu", 8)
			|| param_name_eq(name, "temp-gruu", 9))
		return 0;
	if(name->s[0] == '+')
		return 1;
	for(tag = media_feature_tags; tag->s != NULL; tag++) {
		if(name->len == tag->len && strncasecmp(name->s, tag->s, tag->len) == 0)
			return 1;
	}
	return 0;
}

static int is_gruu_param(const str *name)
{
	return param_name_eq(name, "pub-gruu", 8) || param_name_eq(name, "temp-gruu", 9);
}

/* SIP quoting is not part of the parameter value. */
static str param_value(const param_t *param)
{
	str v = param->body;

	if(v.len >= 2 && v.s[0] == '"' && v.s[v.len - 1] == '"') {
		v.s++;
		v.len -= 2;
	}
	return v;
}

static void append_xml_escaped(str_buffer *buffer, const str *v, int attr)
{
	static str amp = str_init("&amp;");
	static str lt = str_init("&lt;");
	static str gt = str_init("&gt;");
	static str quot = str_init("&quot;");
	str one;
	int i;
	char c;

	for(i = 0; i < v->len; i++) {
		c = v->s[i];
		if(c == '&')
			str_buffer_append_str(buffer, &amp);
		else if(c == '<')
			str_buffer_append_str(buffer, &lt);
		else if(c == '>')
			str_buffer_append_str(buffer, &gt);
		else if(attr && c == '"')
			str_buffer_append_str(buffer, &quot);
		else {
			one.s = v->s + i;
			one.len = 1;
			str_buffer_append_str(buffer, &one);
		}
	}
}

static int record_has_gruu(ucontact_t *c)
{
	param_t *param;

	for(; c; c = c->next) {
		for(param = c->params; param; param = param->next) {
			if(is_gruu_param(&param->name) && param->body.len > 0)
				return 1;
		}
	}
	return 0;
}

/* GRUUs of the other identities in the implicit set, per contact instance.
 * A GRUU names one AoR (RFC 5628 §5), so the registered record's own GRUUs
 * must not be repeated under the other <registration> elements. They live in
 * the other identities' records, which reginfo_update() reads one lock at a
 * time before it builds the document. Reading them from inside a usrloc
 * callback would take a second record lock under the first. */
struct id_gruu {
	str identity;
	str instance;
	str pub;
	str temp;
	int cseq;
	struct id_gruu *next;
};
static struct id_gruu *id_gruus = NULL;

static void free_id_gruus(void)
{
	struct id_gruu *g;

	while(id_gruus) {
		g = id_gruus;
		id_gruus = g->next;
		pkg_free(g);
	}
}

/* Bindings removed while reginfo_defer() holds the publishes back, e.g. the
 * contact that a re-registration with new IPsec ports replaces (save() with
 * max-contacts=1). Published on its own, the removal sent every watcher a
 * second NOTIFY a few milliseconds before the deferred one (KI-152).
 * reginfo_update() lists them as terminated in its single document instead:
 * a full-state document carries every contact with its own state (RFC 3680
 * §5, TS 24.229 5.4.2.1.2). */
struct removed_contact {
	ucontact_t c;		/* strings and params point into this block */
	const void *id;		/* the removed binding, for its contact id */
	int type;			/* UL_CONTACT_DELETE or UL_CONTACT_EXPIRE */
	str aor;
	struct removed_contact *next;
};
static struct removed_contact *removed_contacts = NULL;

/* 0 when the removal is kept for the deferred document. */
static int keep_removed_contact(ucontact_t *c, int type)
{
	struct removed_contact *r;
	param_t *p, *np;
	int n = 0, len;
	char *s;

	for(p = c->params; p; p = p->next)
		n++;
	len = sizeof *r + n * sizeof(param_t) + c->aor->len + c->c.len
			+ c->callid.len + c->instance.len;
	for(p = c->params; p; p = p->next)
		len += p->name.len + p->body.len;
	r = pkg_malloc(len);
	if(!r) {
		LM_ERR("no more pkg memory\n");
		return -1;
	}
	memset(r, 0, sizeof *r + n * sizeof(param_t));
	np = (param_t *)(r + 1);
	s = (char *)(np + n);
#define REMOVED_COPY(_dst, _src) \
	do { \
		(_dst).s = s; \
		(_dst).len = (_src).len; \
		memcpy(s, (_src).s, (_src).len); \
		s += (_src).len; \
	} while(0)
	REMOVED_COPY(r->aor, *c->aor);
	REMOVED_COPY(r->c.c, c->c);
	REMOVED_COPY(r->c.callid, c->callid);
	REMOVED_COPY(r->c.instance, c->instance);
	for(p = c->params; p; p = p->next, np++) {
		np->type = p->type;
		REMOVED_COPY(np->name, p->name);
		REMOVED_COPY(np->body, p->body);
		np->len = p->len;
		np->next = p->next ? np + 1 : NULL;
	}
#undef REMOVED_COPY
	r->c.params = n ? (param_t *)(r + 1) : NULL;
	r->c.aor = &r->aor;
	r->c.domain = c->domain;
	r->c.q = c->q;
	r->c.cseq = c->cseq;
	r->c.expires = c->expires;
	r->id = c;
	r->type = type;
	r->next = removed_contacts;
	removed_contacts = r;
	LM_DBG("removal of %.*s held back for the deferred reginfo document\n",
			c->c.len, c->c.s);
	return 0;
}

/* Drops the held-back removals of aor, or all of them for NULL. */
static int drop_removed(const str *aor)
{
	struct removed_contact **pr = &removed_contacts, *r;
	int n = 0;

	while((r = *pr)) {
		if(aor && !str_match(&r->aor, aor)) {
			pr = &r->next;
			continue;
		}
		*pr = r->next;
		pkg_free(r);
		n++;
	}
	return n;
}

/* Contacts that the request inserted or updated while reginfo_defer() holds
 * the publishes back. reginfo_update() learns from them which contacts are
 * new and which were refreshed (KI-162): TS 24.229 5.4.2.1.2 III) "for
 * contact addresses to be registered: ... set the event attribute within the
 * <contact> element to "registered"; for contact addresses to be
 * re-registered, ... set the event attribute within the <contact> element to
 * "refreshed" or "shortened" according to RFC 3680", and RFC 3680 5.2 "When
 * a contact is refreshed through a REGISTER request, the FSM stays in the
 * same state, but a refreshed event is generated." Kept per request
 * (reginfo_clear_defer()). */
struct touched_contact {
	str aor;
	str c;
	int type;			/* UL_CONTACT_INSERT and/or UL_CONTACT_UPDATE */
	struct touched_contact *next;
};
static struct touched_contact *touched_contacts = NULL;

static struct touched_contact *find_touched(const str *aor, const str *c)
{
	struct touched_contact *t;

	for(t = touched_contacts; t; t = t->next)
		if(str_match(&t->aor, aor) && str_match(&t->c, c))
			return t;
	return NULL;
}

static void keep_touched_contact(ucontact_t *c, int type)
{
	struct touched_contact *t;

	if((t = find_touched(c->aor, &c->c))) {
		t->type |= type;
		return;
	}
	t = pkg_malloc(sizeof *t + c->aor->len + c->c.len);
	if(!t) {
		LM_ERR("no more pkg memory\n");
		return;
	}
	t->aor.s = (char *)(t + 1);
	t->aor.len = c->aor->len;
	memcpy(t->aor.s, c->aor->s, c->aor->len);
	t->c.s = t->aor.s + t->aor.len;
	t->c.len = c->c.len;
	memcpy(t->c.s, c->c.s, c->c.len);
	t->type = type;
	t->next = touched_contacts;
	touched_contacts = t;
}

static void drop_touched(void)
{
	struct touched_contact *t;

	while((t = touched_contacts)) {
		touched_contacts = t->next;
		pkg_free(t);
	}
}

/* UL_CONTACT_INSERT for a contact this request bound anew (also when it was
 * updated afterwards, e.g. by a second save() of the same AoR), else
 * UL_CONTACT_UPDATE for a refreshed one, 0 when the request did not touch
 * it. */
static int touched_type(const str *aor, const str *c)
{
	struct touched_contact *t = find_touched(aor, c);

	if(!t)
		return 0;
	return (t->type & UL_CONTACT_INSERT) ? UL_CONTACT_INSERT : UL_CONTACT_UPDATE;
}

/* A removed binding keeps its id unless the binding that replaced it was
 * given the same address, which would duplicate the id (RFC 3680 5.2). */
static const void *removed_id(struct removed_contact *r, urecord_t *record)
{
	ucontact_t *c;

	for(c = record->contacts; c; c = c->next)
		if((const void *)c == r->id)
			return r;
	return r->id;
}

static int removed_has_gruu(const str *aor)
{
	struct removed_contact *r;
	param_t *param;

	for(r = removed_contacts; r; r = r->next) {
		if(!str_match(&r->aor, aor))
			continue;
		for(param = r->c.params; param; param = param->next)
			if(is_gruu_param(&param->name) && param->body.len > 0)
				return 1;
	}
	return 0;
}

/* usrloc key of a SIP or SIPS identity. tel: identities have no GRUU and
 * return -1. key points into a static buffer. */
static int identity_ul_key(const str *identity, str *key)
{
	static char buf[MAX_URI_SIZE];
	struct sip_uri puri;

	if(parse_uri(identity->s, identity->len, &puri) < 0)
		return -1;
	if(puri.type != SIP_URI_T && puri.type != SIPS_URI_T)
		return -1;
	if(!ul.use_domain) {
		*key = puri.user;
		return 0;
	}
	if(puri.user.len + 1 + puri.host.len > MAX_URI_SIZE)
		return -1;
	memcpy(buf, puri.user.s, puri.user.len);
	buf[puri.user.len] = '@';
	memcpy(buf + puri.user.len + 1, puri.host.s, puri.host.len);
	key->s = buf;
	key->len = puri.user.len + 1 + puri.host.len;
	return 0;
}

/* RFC 5628: first-cseq is required on <temp-gruu>. The temporary GRUU is
 * reassigned by every REGISTER (TS 24.229 5.4.1.2.2F), so the contact's
 * CSeq is the one that created it. */
static void append_gruu(str_buffer *buffer, str *open, str *value, int cseq)
{
	str_buffer_append_str(buffer, open);
	append_xml_escaped(buffer, value, 1);
	if(open == &gr_temp_open)
		str_buffer_append_str_fmt(buffer, &gr_first_cseq, cseq);
	else
		str_buffer_append_str(buffer, &gr_close);
}

/* own_gruu: the stored pub-gruu / temp-gruu belong to this identity.
 * Otherwise the GRUUs come from id_gruus, and a tel: identity gets none.
 * Every <registration> lists the same contacts, so id_idx (the identity
 * index) keeps the contact ids unique within the document (RFC 3680 5.2).
 * copy_pub: the registered identity is listed itself, so its pub-gruu may be
 * repeated under the other identities. */
static void process_xml_for_contact(str_buffer *buffer, ucontact_t *ptr, const void *id,
		int expires, str state, str event,
		const str *identity, int own_gruu, int copy_pub, int id_idx)
{
	param_t *param;	
	struct id_gruu *g;
	if(ptr->q != -1) {
		float q = (float)ptr->q / 1000;

		str_buffer_append_str_fmt(buffer, &contact_s_q, id, id_idx,
				STR_FMT(&state), STR_FMT(&event), expires, q, STR_FMT(&ptr->callid));
	} else {
		// XXX: before was it contact_s_q but no q so changed to contact_s
		str_buffer_append_str_fmt(buffer, &contact_s, id, id_idx,
				STR_FMT(&state), STR_FMT(&event), expires, STR_FMT(&ptr->callid));
	}

	LM_DBG("Appending contact address: <%.*s>\n", STR_FMT(&ptr->c));

	str_buffer_append_str(buffer, &uri_s);
	str_buffer_append_str(buffer, &ptr->c);
	str_buffer_append_str(buffer, &uri_e);

	param = ptr->params;
	while(param) {
		str value;

		if(is_gruu_param(&param->name)) {
			/* RFC 5628 §5: child elements, not unknown-param. */
			value = param_value(param);
			if(own_gruu && value.len > 0)
				append_gruu(buffer,
						param_name_eq(&param->name, "pub-gruu", 8)
								? &gr_pub_open : &gr_temp_open, &value, ptr->cseq);
		} else if(is_feature_tag(&param->name)) {
			/* RFC 3680: the element content is the parameter value. '<' and
			 * '>' are escaped; SIP quotes are not added around it. The RFC
			 * 5628 example quotes it, but a UE seen in the field (IMEI TAC
			 * 35986626) stops answering the NOTIFY when it is quoted. */
			value = param_value(param);
			LM_DBG("Feature tag [%.*s] body [%.*s]\n",
					param->name.len, param->name.s, value.len, value.s);
			str_buffer_append_str(buffer, &unknown_param_open);
			append_xml_escaped(buffer, &param->name, 1);
			if(value.len > 0) {
				str_buffer_append_str(buffer, &unknown_param_mid);
				append_xml_escaped(buffer, &value, 0);
				str_buffer_append_str(buffer, &unknown_param_close);
			} else {
				str_buffer_append_str(buffer, &unknown_param_empty_end);
			}
		}

		param = param->next;
	}

	if(!own_gruu && ptr->instance.len > 0) {
		/* SPEC-DEVIATION: RFC 5628 §5, TS 24.229 5.4.2.1.2 -- the pub-gruu of
		 * the registered identity is also listed under the other SIP
		 * identities, ahead of their own. Samsung IMS 6.0 subscribes for the
		 * default identity with that GRUU as Contact and does not answer a
		 * NOTIFY whose <registration> for that identity lacks it.
		 * Not for a barred registered identity: TS 24.229 5.4.2.1.2 lists
		 * non-barred identities only, and its 200 OK carried the default
		 * identity's GRUUs (5.4.7A.2), which that <registration> lists. */
		str key;

		for(param = copy_pub && identity_ul_key(identity, &key) == 0
					? ptr->params : NULL;
				param; param = param->next) {
			str value;

			if(!param_name_eq(&param->name, "pub-gruu", 8))
				continue;
			value = param_value(param);
			if(value.len > 0)
				append_gruu(buffer, &gr_pub_open, &value, 0);
		}
		for(g = id_gruus; g; g = g->next) {
			if(!str_match(&g->identity, identity)
					|| !str_match(&g->instance, &ptr->instance))
				continue;
			if(g->pub.len > 0)
				append_gruu(buffer, &gr_pub_open, &g->pub, 0);
			if(g->temp.len > 0)
				append_gruu(buffer, &gr_temp_open, &g->temp, g->cseq);
		}
	}

	str_buffer_append_str(buffer, &contact_e);
}

str build_reginfo_full(urecord_t *record, ucontact_t *contact, str aor[], unsigned int aor_count, int type, int * count)
{
	str_buffer *buffer = NULL;
	str x = STR_NULL;
	str state = STR_NULL;
	str event = STR_NULL;
	ucontact_t *ptr;
	struct removed_contact *rc;
	time_t cur_time = time(0);
	int expires = 0;
	int i = 0;
	int own_gruu;
	int copy_pub = 0;
	str key;

	/* A barred registered identity is not among the listed ones. */
	for (i = 0; i < aor_count; i++) {
		if (identity_ul_key(&aor[i], &key) == 0
				&& str_casematch(&key, &record->aor)) {
			copy_pub = 1;
			break;
		}
	}

	buffer = new_str_buffer();
	if(!buffer) {
		LM_ERR("Error allocating str_buffer\n");
		return x;
	}
	str_buffer_append_str(buffer, &xml_start);
	str_buffer_append_str_fmt(buffer,
			(record_has_gruu(record->contacts)
					|| removed_has_gruu(&record->aor) || id_gruus)
					? &r_reginfo_s_gr : &r_reginfo_s,
			VERSION_HOLDER, STR_FMT(&r_full));

	ptr = record->contacts;
	LM_DBG("Records %p\n", ptr);
	while(ptr) {
		if(ptr == contact) {
			switch(type) {
					//richard we only use registered and refreshed and expired and unregistered
				case UL_CONTACT_INSERT:
				case UL_CONTACT_UPDATE:
					state = r_active;
					break;
				case UL_CONTACT_EXPIRE:
				case UL_CONTACT_DELETE:
					state = r_terminated;
					break;
				default:
					state = r_active;
			}
		} else {
			if (VALID_CONTACT(ptr, cur_time)) {
				state = r_active;
			} else {
				state = r_terminated;
			}
		}
		ptr = ptr->next;
	}

	for (i = 0; i < aor_count; i++) {
		own_gruu = identity_ul_key(&aor[i], &key) == 0
				&& str_casematch(&key, &record->aor);

		/* Registration Node. The ids share one record, so the identity index
		 * keeps them unique within the document (RFC 3680 5.2). */
		LM_DBG("Registration Node for AOR %.*s [%.*s]\n", aor[i].len, aor[i].s, STR_FMT(&state));
		str_buffer_append_str_fmt(buffer, &registration_s,
				STR_FMT(&aor[i]), record, i, STR_FMT(&state));

		ptr = record->contacts;
		LM_DBG("Records %p\n", ptr);
		*count = 0;
		while(ptr) {
			expires = (int)(ptr->expires - cur_time);
			LM_DBG("  Contact %.*s (Expires %i, now %i, in %i)\n", ptr->c.len, ptr->c.s, (int)ptr->expires, (int)cur_time, expires);
			*count = *count + 1;
			if(ptr == contact) {
				switch(type) {
						//richard we only use registered and refreshed and expired and unregistered
					case UL_CONTACT_INSERT:
						state = r_active;
						event = r_registered;
						break;
					case UL_CONTACT_UPDATE:
						state = r_active;
						event = r_refreshed;
						break;
					case UL_CONTACT_EXPIRE:
						state = r_terminated;
						event = r_expired;
						expires = 0;
						break;
					case UL_CONTACT_DELETE:
						state = r_terminated;
						event = *removal_event;
						expires = 0;
						break;
					default:
						state = r_active;
						event = r_registered;
				}
			} else {
				if (VALID_CONTACT(ptr, cur_time)) {
					state = r_active;
					/* refreshed by this request (KI-162), else as before */
					event = touched_type(&record->aor, &ptr->c)
							== UL_CONTACT_UPDATE ? r_refreshed : r_registered;
				} else {
					state = r_terminated;
					event = r_expired;
					expires = 0;
				}
			}

			process_xml_for_contact(buffer, ptr, ptr, expires, state, event,
					&aor[i], own_gruu, copy_pub, i);
			ptr = ptr->next;
		}

		/* Bindings removed while the publish was deferred */
		for(rc = removed_contacts; rc; rc = rc->next) {
			if(!str_match(&rc->aor, &record->aor))
				continue;
			*count = *count + 1;
			process_xml_for_contact(buffer, &rc->c, removed_id(rc, record), 0,
					r_terminated,
					rc->type == UL_CONTACT_EXPIRE ? r_expired : *removal_event,
					&aor[i], own_gruu, copy_pub, i);
		}

		str_buffer_append_str(buffer, &registration_e);
	}

	str_buffer_append_str(buffer, &r_reginfo_e);

	if(str_buffer_has_error(buffer)) {
		LM_ERR("str_buffer had memory allocating errors while building\n");
	} else if(!str_buffer_to_str(buffer, &x)) {
		LM_ERR("no more pkg memory\n");
	}

	free_str_buffer(buffer);

	LM_DBG("Returned full reg-info: [%.*s]\n", STR_FMT(&x));

	return x;
}

void reginfo_usrloc_cb(void *binding, ul_cb_type type, ul_cb_extra *_) {
	ucontact_t *contact = (ucontact_t*)binding;
	urecord_t *record = NULL;
	str body = {NULL, 0};
	publ_info_t publ;
	presentity_t presentity;
	str content_type;
	str uri = {NULL, 0};
	struct sip_uri pres_uri;
	char etag_buf[MD5_LEN];
	str etag = {NULL, 0};
	int_str_t * key_value;

	char *at = NULL;
	char id_buf[512];
	int id_buf_len;
	int count = 0, i = 0;
	str aorlist[20];
	unsigned int aor_count = 0;
	csv_record *pai_list = NULL, *pai_head = NULL;
	str s, str_dup;

	/* Get the URecord for the contact */
	LM_DBG("Searching urecord for contact-AOR %.*s (Contact %.*s), type %i\n",
		contact->aor->len, contact->aor->s,
		contact->c.len, contact->c.s, (int)type);
	ul.get_urecord(ul_domain, contact->aor, &record);
	if (record == NULL) {
		LM_DBG("Unable to get urecord for contact-AOR %.*s (Contact %.*s)\n",
			contact->aor->len, contact->aor->s,
			contact->c.len, contact->c.s);
		return;
	}

	/* With usrloc full-sharing every node applies every change. Only the node
	 * that made it publishes; the shared presentity table carries the
	 * document. A replicated copy published too, raced the originating node
	 * and could leave a stale or incomplete document as the last one written. */
	if(ul.in_replication && ul.in_replication()) {
		return;
	}
	/* The script announced with reginfo_defer() that reginfo_update() follows
	 * the save(); only that builds the document with every identity's GRUUs.
	 * A removal goes into that document too (removed_contacts), unless this
	 * record publishes nothing anyway or it cannot be kept; then it is
	 * handled here as before. */
	if(reginfo_deferred && !_pua_reginfo_self_op) {
		if(!(type & (UL_CONTACT_DELETE|UL_CONTACT_EXPIRE))) {
			if(type & (UL_CONTACT_INSERT|UL_CONTACT_UPDATE))
				keep_touched_contact(contact, type);
			return;
		}
		if((ul_identities_key.len <= 0
					|| ((key_value = ul.get_urecord_key(record, &ul_identities_key))
						&& key_value->is_str))
				&& keep_removed_contact(contact, type) == 0)
			return;
	}
	if(_pua_reginfo_self_op == 1) {
		LM_DBG("operation triggered by own action for aor: %.*s (%d)\n",
				record->aor.len, record->aor.s, type);
		return;
	}

	/* Debug Output: */
	LM_DBG("AOR: %.*s (%.*s)\n", record->aor.len, record->aor.s, record->domain->len,
			record->domain->s);
	
	if (ul_identities_key.len > 0) {
		key_value = ul.get_urecord_key(record, &ul_identities_key);
		if (key_value && key_value->is_str) {
			LM_DBG("Got associated identities: %.*s\n", key_value->s.len, key_value->s.s);
			/* keep the head: the loop advances @pai_list, and the list was
			 * never freed (one leaked list per reg-event update) */
			pai_head = pai_list = parse_csv_record(&key_value->s);
			while(pai_list) {
				str_dup = pai_list->s;
				trim(&str_dup);
				if (str_dup.s[0] == '<') {
					// Strip tags <>:
					str_dup.s += 1;
					str_dup.len -= 2;
				}
				if (pkg_nt_str_dup(&s, &str_dup) < 0) {
					LM_ERR("Out of memory\n");
					free_csv_record(pai_head);
					goto error;
				}				
				LM_DBG("  Identity %.*s\n", s.len, s.s);
				aorlist[aor_count] = s;
				aor_count += 1;
				pai_list = pai_list->next;
				if (aor_count >= 20) break;
			}
			free_csv_record(pai_head);
		} else {
			LM_INFO("Looking for identities, but no info found in usrloc - not updating presence\n");
			return;
		}
	}

	/* Create AOR to be published */
	/* Search for @ in the AOR. In case no domain was provided, we will add the "default_domain" */
	at = memchr(record->aor.s, '@', record->aor.len);
	if(!at) {
		uri.len = record->aor.len + reginfo_default_domain.len + 6;
		uri.s = (char *)pkg_malloc(sizeof(char) * uri.len);
		if(uri.s == NULL) {
			LM_ERR("Error allocating memory for URI!\n");
			goto error;
		}
		memset(uri.s, 0, uri.len);
		if(record->aor.len > 0)
			uri.len = snprintf(uri.s, uri.len, "sip:%.*s@%.*s", record->aor.len,
					record->aor.s, reginfo_default_domain.len, reginfo_default_domain.s);
		else
			uri.len = snprintf(uri.s, uri.len, "sip:%.*s", reginfo_default_domain.len,
					reginfo_default_domain.s);
	} else {
		uri.len = record->aor.len + 6;
		uri.s = (char *)pkg_malloc(sizeof(char) * uri.len);
		if(uri.s == NULL) {
			LM_ERR("Error allocating memory for URI!\n");
			goto error;
		}
		uri.len = snprintf(
				uri.s, uri.len, "sip:%.*s", record->aor.len, record->aor.s);
	}

	if (parse_uri(uri.s, uri.len, &pres_uri)<0){
		LM_ERR("bad uri <%.*s>\n", uri.len, uri.s);
		goto error;
	}
	
	if (aor_count == 0) {
		aorlist[0] = uri;
		aor_count = 1;
	}
	
	/* Build the XML-Body: */
	body = build_reginfo_full(record, contact, aorlist, aor_count, type, &count);
	if(body.s == NULL) {
		LM_ERR("Error on creating XML-Body for publish\n");
		goto error;
	}

	LM_DBG("XML-Body (%i entries):\n%.*s\n", count, body.len, body.s);

	if (pres.update_presentity != NULL) {
		if (get_reginfo_event() == NULL)
			goto error;

		/* now we have all the necessary values */
		/* fill in the fields of the structure */
		memset(&presentity, 0, sizeof(presentity_t));
		presentity.domain = pres_uri.host;
		presentity.user   = pres_uri.user;
		presentity.event = reginfo_event;
		if ((type & (UL_CONTACT_DELETE|UL_CONTACT_EXPIRE)) && (count == 0))	{
			presentity.expires = 0;
		} else {
			/* The document must outlive the binding. A fixed 3600 dropped
			 * the row while the contact was still registered, and the next
			 * publish then failed its etag lookup. */
			ucontact_t *c;
			time_t now = time(NULL);
			time_t remain = 0;

			for (c = record->contacts; c; c = c->next) {
				time_t left;

				if (c->expires == 0)
					left = 3600;
				else if (c->expires > now)
					left = c->expires - now;
				else
					continue;
				if (left > remain)
					remain = left;
			}
			presentity.expires = remain > 0 ? (int)remain : 3600;
		}
		presentity.received_time = (int)time(NULL);
		/* Any node sharing the presentity table can publish for this AoR,
		 * and a urecord key does not replicate after the record is created.
		 * An etag derived from the AoR addresses the same row on every node:
		 * a publish upserts it and a delete finds it. */
		id_buf_len = snprintf(id_buf, sizeof(id_buf), "%.*s",
				record->aor.len, record->aor.s);
		etag.s = id_buf;
		etag.len = id_buf_len;
		MD5StringArray(etag_buf, &etag, 1);
		presentity.new_etag.s = etag_buf;
		presentity.new_etag.len = MD5_LEN;
		if (presentity.expires == 0)
			presentity.old_etag = presentity.new_etag;
		else
			presentity.etag_new = 1;
		LM_DBG("etag_new = %i, new_etag %.*s, old_etag %.*s\n", presentity.etag_new,
		  presentity.new_etag.len, presentity.new_etag.s,
		  presentity.old_etag.len, presentity.old_etag.s);
		
		presentity.body = body;

		/* query the database and update or insert */
		if(reginfo_update_presentity(&presentity) <0)
		{
			LM_ERR("when updating presentity\n");
			goto error;
		}

		LM_DBG("etag_new = %i, new_etag %.*s, old_etag %.*s\n", presentity.etag_new,
		  presentity.new_etag.len, presentity.new_etag.s,
		  presentity.old_etag.len, presentity.old_etag.s);
	}

	if (publish_reginfo && pua.send_publish != NULL) {
		content_type.s = "application/reginfo+xml";
		content_type.len = 23;


		memset(&publ, 0, sizeof(publ_info_t));

		publ.pres_uri = &uri;
		publ.body = &body;
		id_buf_len = snprintf(id_buf, sizeof(id_buf), "REGINFO_PUBLISH.%.*s@%.*s",
				record->aor.len, record->aor.s, record->domain->len, record->domain->s);
		publ.id.s = id_buf;
		publ.id.len = id_buf_len;
		publ.content_type = content_type;
		publ.expires = 3600;

		/* make UPDATE_TYPE, as if this "publish dialog" is not found
		by pua it will fallback to INSERT_TYPE anyway */
		publ.flag |= UPDATE_TYPE;
		publ.source_flag |= REGINFO_PUBLISH;
		publ.event |= REGINFO_EVENT;
		publ.extra_headers = NULL;

		if(outbound_proxy.s && outbound_proxy.len)
			publ.outbound_proxy = outbound_proxy;

		if(pua.send_publish(&publ) < 0) {
			LM_ERR("Error while sending publish\n");
		}
	}
error:
	for (i = 0; i < aor_count; i++) {
		if (aorlist[i].s == uri.s)
			uri.s = NULL; /* the AoR itself is the only entry */
		pkg_free(aorlist[i].s);
	}
	/* otherwise the AoR URI is not in the list and leaked on every call */
	if(uri.s)
		pkg_free(uri.s);
	if(body.s)
		pkg_free(body.s);

	return;
}

static int add_id_gruu(const str *identity, ucontact_t *c)
{
	struct id_gruu *g;
	param_t *param;
	str pub = STR_NULL, temp = STR_NULL;
	char *p;

	for(param = c->params; param; param = param->next) {
		if(param_name_eq(&param->name, "pub-gruu", 8))
			pub = param_value(param);
		else if(param_name_eq(&param->name, "temp-gruu", 9))
			temp = param_value(param);
	}
	if(pub.len <= 0 && temp.len <= 0)
		return 0;

	g = pkg_malloc(sizeof *g + identity->len + c->instance.len
			+ pub.len + temp.len);
	if(!g) {
		LM_ERR("no more pkg memory\n");
		return -1;
	}
	p = (char *)(g + 1);
	g->identity.s = p;
	g->identity.len = identity->len;
	memcpy(p, identity->s, identity->len);
	p += identity->len;
	g->instance.s = p;
	g->instance.len = c->instance.len;
	memcpy(p, c->instance.s, c->instance.len);
	p += c->instance.len;
	g->pub.s = p;
	g->pub.len = pub.len > 0 ? pub.len : 0;
	if(g->pub.len)
		memcpy(p, pub.s, pub.len);
	p += g->pub.len;
	g->temp.s = p;
	g->temp.len = temp.len > 0 ? temp.len : 0;
	if(g->temp.len)
		memcpy(p, temp.s, temp.len);
	g->cseq = c->cseq;
	g->next = id_gruus;
	id_gruus = g;
	return 0;
}

/* Fills id_gruus for the identities of aor other than aor itself. Each
 * record is locked on its own, never nested. */
static void collect_id_gruus(str *aor)
{
	urecord_t *record = NULL;
	ucontact_t *c;
	int_str_t *key_value;
	csv_record *list, *it;
	str ids = STR_NULL, id, key, key_copy;

	if(ul_identities_key.len <= 0)
		return;

	ul.lock_udomain(ul_domain, aor);
	ul.get_urecord(ul_domain, aor, &record);
	if(record) {
		key_value = ul.get_urecord_key(record, &ul_identities_key);
		if(key_value && key_value->is_str && key_value->s.len > 0
				&& pkg_str_dup(&ids, &key_value->s) < 0)
			LM_ERR("no more pkg memory\n");
	}
	ul.unlock_udomain(ul_domain, aor);
	if(!ids.s)
		return;

	list = parse_csv_record(&ids);
	for(it = list; it; it = it->next) {
		id = it->s;
		trim(&id);
		if(id.len >= 2 && id.s[0] == '<') {
			id.s++;
			id.len -= 2;
		}
		if(identity_ul_key(&id, &key) < 0 || str_casematch(&key, aor))
			continue;
		if(pkg_str_dup(&key_copy, &key) < 0) {
			LM_ERR("no more pkg memory\n");
			break;
		}
		record = NULL;
		ul.lock_udomain(ul_domain, &key_copy);
		ul.get_urecord(ul_domain, &key_copy, &record);
		for(c = record ? record->contacts : NULL; c; c = c->next) {
			if(c->instance.len > 0 && add_id_gruu(&id, c) < 0)
				break;
		}
		ul.unlock_udomain(ul_domain, &key_copy);
		pkg_free(key_copy.s);
	}
	free_csv_record(list);
	pkg_free(ids.s);
}

int w_reginfo_update(struct sip_msg *msg, str * aor) {
	reginfo_deferred = 0;
	return reginfo_publish_aor(aor);
}

/* Publishes the removals held back by a request that did not reach
 * reginfo_update() for their record. */
static void flush_removed(void)
{
	str aor;

	while(removed_contacts) {
		if(pkg_str_dup(&aor, &removed_contacts->aor) < 0) {
			LM_ERR("no more pkg memory, %d held-back removals not published\n",
					drop_removed(NULL));
			return;
		}
		reginfo_publish_aor(&aor);
		pkg_free(aor.s);
	}
}

/* Publishes the document of aor and drops its held-back removals. */
static int reginfo_publish_aor(str *aor) {
	urecord_t *record = NULL;
	struct removed_contact *r;
	int n;

	collect_id_gruus(aor);

	/* Let's lock that domain for this AOR: */
	ul.lock_udomain(ul_domain, aor);
	/* Get the URecord for the contact */
	LM_DBG("Searching urecord for contact-AOR %.*s\n",
		aor->len, aor->s);
	ul.get_urecord(ul_domain, aor, &record);
	if (record == NULL) {
		LM_DBG("Unable to get urecord for contact-AOR %.*s\n",
			aor->len, aor->s);
		/* Let's lock that domain for this AOR: */
		ul.unlock_udomain(ul_domain, aor);
		free_id_gruus();
		if ((n = drop_removed(aor)) > 0)
			LM_WARN("record %.*s is gone, the removal of %d binding(s) "
				"is not published\n", aor->len, aor->s, n);
		return -1;
	}
	for (r = removed_contacts; r && !str_match(&r->aor, aor); r = r->next)
		;
	if (record->contacts) {
		/* the event of the first contact as the request set it (KI-162);
		 * without a deferred save() the guess of before: a refresh when the
		 * record has more than one contact */
		n = touched_type(aor, &record->contacts->c);
		if (!n)
			n = record->contacts->next ? UL_CONTACT_UPDATE : UL_CONTACT_INSERT;
		reginfo_usrloc_cb((void*)record->contacts, n, NULL);
	} else if (r) {
		/* Only removed bindings left: published as a removal, as without
		 * reginfo_defer(). */
		reginfo_usrloc_cb((void*)&r->c, r->type, NULL);
	} else {
		LM_DBG("Registered, but no contacts. Not updating Reg-Info-State");
	}

	/* Let's lock that domain for this AOR: */
	ul.unlock_udomain(ul_domain, aor);
	free_id_gruus();
	drop_removed(aor);
	return 1;
}
