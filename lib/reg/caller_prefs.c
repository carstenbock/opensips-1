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

/*
 * A caller says which of the callee's contacts it wants with Accept-Contact
 * and Reject-Contact, and whether the proxy may fork with Request-Disposition
 * (RFC 3841). TS 24.229 5.4.3.3 has the S-CSCF apply them when it builds the
 * target set of a terminating request; the IP-SM-GW relies on it to reach
 * only contacts that registered +g.3gpp.smsip (TS 24.341 5.3.3.4.3).
 *
 * The capabilities of a contact are the feature parameters of its registered
 * Contact (RFC 3840). They are read from ucontact->attr, so the script has to
 * store the Contact parameters there (registrar "attr_avp").
 *
 * Everything here points into the request and into the contacts; nothing is
 * allocated. The state is valid from reg_cp_parse() until the next call.
 */

#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "../../dprint.h"
#include "../../qvalue.h"
#include "../../ut.h"
#include "../../parser/parse_list_hdr.h"

#include "caller_prefs.h"

#define CP_MAX_CT_PARAMS 32

int reg_caller_prefs_max = 20;

struct cp_term {
	str name;
	str val;  /* val.s == NULL: no value, which stands for TRUE */
};

struct cp_pred {
	int reject;    /* from Reject-Contact */
	int require;
	int explicit;
	int nterms;
	struct cp_term terms[CP_MAX_TERMS];
};

static struct {
	int npreds;
	int naccept;
	int implicit;  /* the preferences are implicit ones (RFC 3841 7.2.2) */
	int no_fork;
	struct cp_pred preds[CP_MAX_PREDS];
} cp;

static str cp_true = str_init("TRUE");

/* the feature tags of the base set, RFC 3840 section 9 */
static str cp_base_tags[] = {
	str_init("audio"), str_init("automata"), str_init("class"),
	str_init("duplex"), str_init("data"), str_init("control"),
	str_init("mobility"), str_init("description"), str_init("events"),
	str_init("priority"), str_init("methods"), str_init("extensions"),
	str_init("schemes"), str_init("application"), str_init("video"),
	str_init("language"), str_init("type"), str_init("isfocus"),
	str_init("actor"), str_init("text"), STR_NULL
};

static inline int cp_name_eq(const str *a, const str *b)
{
	return a->len == b->len && strncasecmp(a->s, b->s, a->len) == 0;
}

static int cp_is_feature(const str *name)
{
	int i;

	if (name->len > 1 && name->s[0] == '+')
		return 1;
	for (i = 0; cp_base_tags[i].s; i++)
		if (cp_name_eq(name, &cp_base_tags[i]))
			return 1;
	return 0;
}

static inline void cp_trim(str *s)
{
	while (s->len > 0 && (s->s[0] == ' ' || s->s[0] == '\t'
	        || s->s[0] == '\r' || s->s[0] == '\n')) {
		s->s++;
		s->len--;
	}
	while (s->len > 0 && (s->s[s->len - 1] == ' ' || s->s[s->len - 1] == '\t'
	        || s->s[s->len - 1] == '\r' || s->s[s->len - 1] == '\n'))
		s->len--;
}

/*
 * Cut the next element off @in, up to the separator @sep outside of quotes.
 * Return: 1 with the trimmed element in @out, 0 at the end of @in, -1 for an
 * empty element or a quote that is not closed (nothing is left in @in then).
 * A separator at the very end is not an element; cp_ends_with() finds it.
 */
static int cp_split(str *in, char sep, str *out)
{
	int i, in_quote = 0;

	if (in->len <= 0)
		return 0;

	for (i = 0; i < in->len; i++) {
		if (in_quote && in->s[i] == '\\' && i + 1 < in->len)
			i++;
		else if (in->s[i] == '"')
			in_quote = !in_quote;
		else if (!in_quote && in->s[i] == sep)
			break;
	}
	if (in_quote) {
		in->len = 0;
		return -1;
	}

	out->s = in->s;
	out->len = i;
	cp_trim(out);

	if (i < in->len) {
		in->s += i + 1;
		in->len -= i + 1;
	} else {
		in->len = 0;
	}

	return out->len ? 1 : -1;
}

/* Whether the last character of @s, white space aside, is @c. */
static int cp_ends_with(str s, char c)
{
	cp_trim(&s);
	return s.len > 0 && s.s[s.len - 1] == c;
}

/* Split "name" or "name=value" and drop the quotes of a quoted value. */
static int cp_param(str *param, str *name, str *val)
{
	char *eq = q_memchr(param->s, '=', param->len);

	if (!eq) {
		*name = *param;
		val->s = NULL;
		val->len = 0;
		return 0;
	}

	name->s = param->s;
	name->len = eq - param->s;
	cp_trim(name);
	val->s = eq + 1;
	val->len = param->len - (eq + 1 - param->s);
	cp_trim(val);
	if (name->len == 0)
		return -1;

	if (val->len > 0 && val->s[0] == '"') {
		if (val->len < 2 || val->s[val->len - 1] != '"')
			return -1;
		val->s++;
		val->len -= 2;
	}
	if (val->len == 0)
		return -1;

	return 0;
}

/* A string-value: "<...>", compared as a whole and case-sensitive. */
static inline int cp_is_string(const str *v)
{
	return v->len >= 2 && v->s[0] == '<' && v->s[v->len - 1] == '>';
}

/* The next value of a tag-value-list; @neg is set for a "!" value. */
static int cp_next_val(str *list, str *v, int *neg)
{
	int rc = cp_split(list, ',', v);

	if (rc <= 0)
		return rc;

	*neg = 0;
	if (v->s[0] == '!') {
		*neg = 1;
		v->s++;
		v->len--;
		cp_trim(v);
		if (v->len == 0)
			return -1;
	}
	return 1;
}

static int cp_number(const char *s, int len, double *d)
{
	char buf[32], *end;

	if (len <= 0 || len >= (int)sizeof buf)
		return -1;
	memcpy(buf, s, len);
	buf[len] = '\0';
	if (!((buf[0] >= '0' && buf[0] <= '9') || buf[0] == '+' || buf[0] == '-'))
		return -1;
	*d = strtod(buf, &end);
	return *end == '\0' ? 0 : -1;
}

/*
 * A numeric value as the interval it stands for (RFC 3841 section 8):
 * "#=n", "#>=n", "#<=n" or the range "#n:m".
 */
static int cp_interval(const str *v, double *lo, double *hi)
{
	const char *p = v->s + 1, *colon;
	int len = v->len - 1;

	if (len >= 2 && p[0] == '>' && p[1] == '=') {
		*hi = HUGE_VAL;
		return cp_number(p + 2, len - 2, lo);
	}
	if (len >= 2 && p[0] == '<' && p[1] == '=') {
		*lo = -HUGE_VAL;
		return cp_number(p + 2, len - 2, hi);
	}
	if (len >= 1 && p[0] == '=') {
		if (cp_number(p + 1, len - 1, lo) < 0)
			return -1;
		*hi = *lo;
		return 0;
	}

	colon = q_memchr((char *)p, ':', len);
	if (!colon)
		return -1;
	if (cp_number(p, colon - p, lo) < 0
	        || cp_number(colon + 1, len - (colon + 1 - p), hi) < 0)
		return -1;
	return *lo <= *hi ? 0 : -1;
}

/*
 * Whether two single values can hold together. With @within, whether all of
 * @a lies inside @b, which is what makes a "!" value exclude it.
 */
static int cp_val_meets(const str *a, const str *b, int within)
{
	double alo, ahi, blo, bhi;

	if (a->s[0] == '#' || b->s[0] == '#') {
		if (a->s[0] != b->s[0] || cp_interval(a, &alo, &ahi) < 0
		        || cp_interval(b, &blo, &bhi) < 0)
			return 0;
		if (within)
			return alo >= blo && ahi <= bhi;
		return alo <= bhi && blo <= ahi;
	}

	return a->len == b->len && strncasecmp(a->s, b->s, a->len) == 0;
}

/*
 * A tag-value-list is a disjunction. With a "!" value in it, it holds for
 * every value but one (@except), or for every value at all: two different
 * "!" values, or a plain value that names the excluded one.
 */
static int cp_list_open(const str *list, str *except)
{
	str rest = *list, v, pos;
	int neg, open = 0;

	except->s = NULL;
	except->len = 0;

	while (cp_next_val(&rest, &v, &neg) > 0) {
		if (!neg)
			continue;
		if (!open) {
			open = 1;
			*except = v;
		} else if (except->s && !(cp_val_meets(&v, except, 1)
		        && cp_val_meets(except, &v, 1))) {
			except->s = NULL;
		}
	}

	if (open && except->s) {
		rest = *list;
		while (cp_next_val(&rest, &pos, &neg) > 0)
			if (!neg && cp_val_meets(except, &pos, 1)) {
				except->s = NULL;
				break;
			}
	}

	return open;
}

/* Whether the list @a has a plain value that @except does not exclude. */
static int cp_list_outside(const str *a, const str *except)
{
	str rest = *a, v;
	int neg;

	while (cp_next_val(&rest, &v, &neg) > 0)
		if (!neg && (!except->s || !cp_val_meets(&v, except, 1)))
			return 1;
	return 0;
}

/*
 * The matching operation of RFC 2533 for one feature tag: whether a value
 * exists that satisfies both the caller's filter @a and the contact's @b.
 */
static int cp_match(const str *a, const str *b)
{
	str ra, rb, va, vb, ea, eb;
	int na, nb, open_a, open_b;

	if (!a->s)
		a = &cp_true;
	if (!b->s)
		b = &cp_true;

	if (cp_is_string(a) || cp_is_string(b))
		return a->len == b->len && memcmp(a->s, b->s, a->len) == 0;

	open_a = cp_list_open(a, &ea);
	open_b = cp_list_open(b, &eb);

	if (open_a && open_b)
		return 1;
	if (open_a)
		return cp_list_outside(b, &ea);
	if (open_b)
		return cp_list_outside(a, &eb);

	ra = *a;
	while (cp_next_val(&ra, &va, &na) > 0) {
		rb = *b;
		while (cp_next_val(&rb, &vb, &nb) > 0)
			if (cp_val_meets(&va, &vb, 0))
				return 1;
	}
	return 0;
}

/* Refuse a filter value of the request that cannot be evaluated. */
static int cp_check_val(const str *val)
{
	str rest, v;
	int neg, rc;
	double lo, hi;

	if (!val->s || cp_is_string(val))
		return 0;

	rest = *val;
	while ((rc = cp_next_val(&rest, &v, &neg)) > 0)
		if (v.s[0] == '#' && cp_interval(&v, &lo, &hi) < 0)
			return -1;
	return rc;
}

/* One Accept-Contact / Reject-Contact header field: "*;param;param, *;..." */
static int cp_parse_hf(str body, int reject)
{
	static str s_require = str_init("require"), s_explicit = str_init("explicit");
	str value, param, name, val;
	struct cp_pred *pred;
	int rc, first;

	if (cp_ends_with(body, ','))
		return -1;

	while ((rc = cp_split(&body, ',', &value)) > 0) {
		if (cp_ends_with(value, ';'))
			return -1;
		if (cp.npreds >= reg_caller_prefs_max || cp.npreds >= CP_MAX_PREDS) {
			LM_INFO("more than %d caller preferences\n", cp.npreds);
			return -1;
		}

		pred = &cp.preds[cp.npreds];
		memset(pred, 0, sizeof *pred);
		pred->reject = reject;

		first = 1;
		while ((rc = cp_split(&value, ';', &param)) > 0) {
			if (first) {
				first = 0;
				if (param.len != 1 || param.s[0] != '*')
					return -1;
				continue;
			}

			if (cp_param(&param, &name, &val) < 0)
				return -1;

			if (!cp_is_feature(&name)) {
				if (!reject && !val.s && cp_name_eq(&name, &s_require))
					pred->require = 1;
				else if (!reject && !val.s && cp_name_eq(&name, &s_explicit))
					pred->explicit = 1;
				/* any other parameter is not a preference */
				continue;
			}

			if (cp_check_val(&val) < 0)
				return -1;
			if (pred->nterms == CP_MAX_TERMS) {
				LM_INFO("more than %d feature tags in a caller preference\n",
				        CP_MAX_TERMS);
				return -1;
			}
			pred->terms[pred->nterms].name = name;
			pred->terms[pred->nterms].val = val;
			pred->nterms++;
		}
		if (rc < 0 || first)
			return -1;

		cp.npreds++;
		if (!reject)
			cp.naccept++;
	}

	return rc;
}

static inline int cp_hdr_is(const struct hdr_field *hdr, const char *name,
                            char compact)
{
	int len = strlen(name);

	if (hdr->name.len == 1)
		return (hdr->name.s[0] | 0x20) == compact;
	return hdr->name.len == len && strncasecmp(hdr->name.s, name, len) == 0;
}

/*
 * Without explicit preferences the method, and for a SUBSCRIBE the event
 * package, are preferences: a required, not explicit Accept-Contact
 * (RFC 3841 7.2.2).
 */
static void cp_implicit(struct sip_msg *msg)
{
	static str s_methods = str_init("methods"), s_events = str_init("events");
	struct cp_pred *pred = &cp.preds[0];
	str event;
	char *semi;

	memset(pred, 0, sizeof *pred);
	pred->require = 1;
	pred->terms[0].name = s_methods;
	pred->terms[0].val = msg->REQ_METHOD_S;
	pred->nterms = 1;

	if (msg->REQ_METHOD == METHOD_SUBSCRIBE && msg->event) {
		event = msg->event->body;
		semi = q_memchr(event.s, ';', event.len);
		if (semi)
			event.len = semi - event.s;
		cp_trim(&event);
		if (event.len > 0) {
			pred->terms[1].name = s_events;
			pred->terms[1].val = event;
			pred->nterms = 2;
		}
	}

	cp.npreds = cp.naccept = 1;
	cp.implicit = 1;
}

int reg_cp_parse(struct sip_msg *msg)
{
	static str s_no_fork = str_init("no-fork");
	struct hdr_field *hdr;

	cp.npreds = cp.naccept = cp.implicit = cp.no_fork = 0;

	if (parse_headers(msg, HDR_EOH_F, 0) < 0) {
		LM_ERR("failed to parse the headers\n");
		return -1;
	}

	for (hdr = msg->headers; hdr; hdr = hdr->next) {
		if (cp_hdr_is(hdr, "Accept-Contact", 'a')) {
			if (cp_parse_hf(hdr->body, 0) < 0)
				goto bad;
		} else if (cp_hdr_is(hdr, "Reject-Contact", 'j')) {
			if (cp_parse_hf(hdr->body, 1) < 0)
				goto bad;
		} else if (cp_hdr_is(hdr, "Request-Disposition", 'd')) {
			/* SPEC-DEVIATION: RFC 3841 9.1 -- of the directives only
			 * "no-fork" is acted on. "sequential" needs serial forking,
			 * which the lookup does not do; the contacts that are left
			 * are still forked to in parallel. */
			if (list_hdr_has_option(hdr, &s_no_fork) == 0)
				cp.no_fork = 1;
		}
	}

	if (cp.npreds == 0)
		cp_implicit(msg);

	return 0;

bad:
	LM_INFO("caller preferences refused: <%.*s: %.*s>\n",
	        hdr->name.len, hdr->name.s, hdr->body.len, hdr->body.s);
	cp.npreds = cp.naccept = 0;
	return -1;
}

/* The feature parameters of a registered contact (RFC 3841 7.2.3). */
static int cp_contact_features(const ucontact_t *ct, struct cp_term *feat)
{
	str rest = ct->attr, param, name, val;
	int n = 0;

	if (!rest.s)
		return 0;

	/* the stored parameters may start with the separator */
	cp_trim(&rest);
	while (rest.len > 0 && rest.s[0] == ';') {
		rest.s++;
		rest.len--;
	}

	while (rest.len > 0 && n < CP_MAX_CT_PARAMS) {
		if (cp_split(&rest, ';', &param) <= 0)
			continue;
		if (cp_param(&param, &name, &val) < 0 || !cp_is_feature(&name))
			continue;
		feat[n].name = name;
		feat[n].val = val;
		n++;
	}

	return n;
}

static struct cp_term *cp_find(struct cp_term *feat, int nfeat, const str *name)
{
	int i;

	for (i = 0; i < nfeat; i++)
		if (cp_name_eq(&feat[i].name, name))
			return &feat[i];
	return NULL;
}

/*
 * Whether a contact stays in the target set, and its caller preference Qa
 * (RFC 3841 7.2.4).
 */
static int cp_contact(const ucontact_t *ct, double *qa)
{
	struct cp_term feat[CP_MAX_CT_PARAMS], *f;
	struct cp_pred *pred;
	int nfeat, i, t, present, match, nscores = 0;
	double score, sum = 0;

	*qa = 1.0;

	/* a contact without feature parameters is immune to the preferences */
	nfeat = cp_contact_features(ct, feat);
	if (nfeat == 0)
		return 1;

	for (i = 0; i < cp.npreds; i++) {
		pred = &cp.preds[i];
		present = 0;
		match = 1;
		for (t = 0; t < pred->nterms; t++) {
			f = cp_find(feat, nfeat, &pred->terms[t].name);
			if (!f)
				continue;
			present++;
			if (!cp_match(&pred->terms[t].val, &f->val))
				match = 0;
		}

		if (pred->reject) {
			/* Reject-Contact removes a contact only when it registered
			 * every feature tag of the predicate. One without a feature
			 * tag would match every contact; it is not acted on. */
			if (pred->nterms > 0 && present == pred->nterms && match)
				return 0;
			continue;
		}

		if (!match) {
			if (pred->require)
				return 0;
			continue;
		}

		score = pred->nterms ? (double)present / pred->nterms : 1.0;
		if (score < 1.0 && pred->explicit) {
			if (pred->require)
				return 0;
			score = 0;
		}
		sum += score;
		nscores++;
	}

	if (cp.naccept > 0)
		*qa = nscores ? sum / nscores : 0;

	return 1;
}

int reg_cp_filter(ucontact_t **cts, int count)
{
	int i, kept = 0, filter = 1, best = -1;
	double qa, best_qa = 0;
	qvalue_t q, best_q = 0;

	for (i = 0; i < count; i++)
		if (cp_contact(cts[i], &qa))
			kept++;

	/* Implicit preferences that leave no contact are dropped: the request
	 * goes to the original target set, so that the caller gets the answer
	 * of the UA (405, 489) and not a 480 (RFC 3841 7.2.4). */
	if (kept == 0 && cp.implicit)
		filter = 0;

	kept = 0;
	for (i = 0; i < count; i++) {
		qa = 1.0;
		if (filter && !cp_contact(cts[i], &qa)) {
			LM_DBG("contact <%.*s> does not meet the caller preferences\n",
			       cts[i]->c.len, cts[i]->c.s);
			continue;
		}

		/* the best contact: the callee's q first, then Qa */
		q = cts[i]->q == Q_UNSPECIFIED ? MAX_Q : cts[i]->q;
		if (best < 0 || q > best_q || (q == best_q && qa > best_qa)) {
			best = kept;
			best_q = q;
			best_qa = qa;
		}
		cts[kept++] = cts[i];
	}

	if (cp.no_fork && kept > 1) {
		LM_DBG("no-fork: only <%.*s> of %d contacts\n",
		       cts[best]->c.len, cts[best]->c.s, kept);
		cts[0] = cts[best];
		kept = 1;
	}

	cts[kept] = NULL;
	return kept;
}
