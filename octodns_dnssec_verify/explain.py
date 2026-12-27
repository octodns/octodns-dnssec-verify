#
# Puts what's known of a zone in words, for people who aren't DNSSEC experts.
# The words are in texts, this only picks and joins them.
#

import re
from dataclasses import dataclass
from datetime import datetime, timezone

import dns.rdatatype

from . import texts
from .checks import (
    CURRENT,
    DIGEST_MISMATCH,
    EXPIRED,
    EXPIRES_SOON,
    FAMILY_UNREACHABLE,
    KEY_MISMATCH,
    NO_DNSKEY,
    NO_SEP,
    NONE_ANSWERED,
    NOT_CURRENT,
    NOT_ON_ALL,
    NOT_YET_VALID,
    ONLY_AT_PARENT,
    ONLY_IN_ZONE,
    SOME_DONT_WORK,
    SOME_FAILED,
    SOME_UNCHECKED,
    WORKS,
    DsDetail,
    KeyDetail,
    NameserverDetail,
    ServerDetail,
    SignatureDetail,
)
from .observe import LAME, NO_ANSWER, UNCHECKED
from .provider import ProviderBlocker, ProviderDetail, ProviderKeyDetail
from .validate import (
    DNSKEY_SIGNATURE,
    DS_UNKNOWN,
    FAILS,
    FORBIDDEN_ALGORITHM,
    INVALID,
    NO_KEY,
    NO_MATCHING_KEY,
    NOT_CHECKED,
    UNKNOWN,
    UNKNOWN_DIGEST_TYPE,
    UNSUPPORTED_ALGORITHM,
    UNVERIFIABLE,
)
from .verdict import (
    DELEGATION_UNKNOWN,
    INCOMPLETE,
    KEYS_NOT_SHARED,
    NO_CANDIDATES,
    NOT_DELEGATED,
    PENDING,
    SHARED_DELEGATION,
    evaluate,
)

_TERM_RE = re.compile(r'\[\[(\w+)\]\]')
_EACH_RE = re.compile(r'<<(?:(on|from) )?(every|any) (\w+)>>')
_WORDS_RE = re.compile(r'<<(\w+)>>')
# what a DS record is on a server where it works, and where it may
_WORKS = {WORKS, NO_SEP}
_MAY_WORK = {NOT_CHECKED, UNVERIFIABLE}
# what's up with signatures on a server that validators reject for it
_NOT_SIGNED = {FORBIDDEN_ALGORITHM, INVALID, NO_KEY, UNSUPPORTED_ALGORITHM}
# what verdict has as a reason for a DS record that isn't one of its own, the
# blockers or the notes of the zone have it already
_OF_ZONE = {
    FAMILY_UNREACHABLE,
    DELEGATION_UNKNOWN,
    INCOMPLETE,
    NOT_DELEGATED,
    SHARED_DELEGATION,
    'nameservers-signed',
}
# more of an error than this doesn't help anyone
_MAX_ERROR = 300


@dataclass(frozen=True)
class Term:
    '''
    What a word means.
    '''

    title: str
    text: str


@dataclass(frozen=True)
class VerdictText:
    '''
    A zone's status in words.
    '''

    #: The verdict's status and reasons, to go by in code.
    status: str
    reasons: tuple[str, ...]
    #: The status in a word or a few.
    title: str
    #: What that means for the zone, a sentence.
    summary: str
    #: What else there is to it, a line each.
    details: tuple[str, ...]
    #: The terms in the text, see :func:`glossary`.
    terms: tuple[str, ...]


@dataclass(frozen=True)
class FindingText:
    '''
    What a check found in words.
    '''

    #: The finding's check, status and code, to go by in code.
    check: str
    status: str
    code: str
    #: The status in a word or two.
    title: str
    #: What was found, a sentence.
    summary: str
    #: What that means and what can be done, empty when there's nothing to say.
    meaning: str
    #: What it's based on, a line each.
    details: tuple[str, ...]
    #: The terms in the text, see :func:`glossary`.
    terms: tuple[str, ...]


@dataclass(frozen=True)
class FirstDsText:
    '''
    Whether DS records can be published as a zone's first, in words.
    '''

    go: bool
    #: What's in the way, each reason once. Those of the providers are in
    #: :mod:`octodns_dnssec_verify.provider`, the others in
    #: :mod:`octodns_dnssec_verify.verdict` and what that uses. Without records
    #: there are the verdict's too, for the one that has the least in the way.
    reasons: tuple[str, ...]
    summary: str
    #: What that means.
    meaning: str
    #: The DS records that it's about, their RDATA text.
    records: tuple[str, ...]
    #: What's in the way, a line each.
    details: tuple[str, ...]
    #: What to know about it that isn't in the way, a line each.
    notes: tuple[str, ...]
    #: The terms in the text, see :func:`glossary`.
    terms: tuple[str, ...]


@dataclass(frozen=True)
class Explanation:
    '''
    All that's known of a zone in words, see :func:`explain`. Everything in it
    is safe to print, what came from the DNS has no control characters left.
    '''

    zone: str
    verdict: VerdictText
    #: Most severe first.
    findings: tuple[FindingText, ...]
    #: None when that wasn't asked for or the parent has DS records.
    first_ds: FirstDsText | None = None


def escaped(text):
    '''
    Text that came from the DNS or quotes it, with everything that could do
    something to a terminal or a log escaped the way it is in names, and
    backslashes, so that none can pass for that.
    '''
    return escaped_name(str(text).replace('\\', '\\\\'))


def quoted(text):
    '''
    The same in quotes, for a name from the config: that can be empty and have
    commas and quotes.
    '''
    return '"{}"'.format(escaped(text).replace('"', '\\"'))


def escaped_name(name):
    '''
    The same for a name, which has its backslashes escaped as it is.
    '''

    def escape(c):
        if ord(c) < 256:
            return f'\\{ord(c):03d}'
        return f'\\u{ord(c):04x}' if ord(c) < 0x10000 else f'\\U{ord(c):08x}'

    return ''.join(c if c.isprintable() else escape(c) for c in str(name))


def _error(error):
    # some of dnspython's have several lines
    text = ' '.join(str(error or '').split()) or texts.ERROR_UNKNOWN
    text = escaped(text).rstrip('.')
    return text if len(text) <= _MAX_ERROR else f'{text[:_MAX_ERROR]}...'


def _join(items):
    *rest, last = items
    return f'{", ".join(rest)} {texts.AND} {last}' if rest else last


def _capital(text):
    return text[:1].upper() + text[1:]


def _when(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime(
        '%Y-%m-%dT%H:%M:%SZ'
    )


def _number(number, names):
    # some versions of dnspython have an enum for it, with other text
    number = int(number)
    return f'{number} ({names[number]})' if number in names else str(number)


def _tags(keys):
    # in words, of keys that can be on several servers
    return _join([str(tag) for tag in sorted({key.key_tag for key in keys})])


def _grouped(pairs):
    # the second ones by the first ones, in order
    ret = {}
    for key, value in pairs:
        ret.setdefault(key, []).append(value)
    return ret.items()


def _lookup(table, key):
    # everything there is has a text, tests see to that. If something's missed
    # it's still told that there's something.
    return table.get(key) or texts.MISSING.format(key=key)


def _family(server):
    return 'IPv6' if ':' in server.address else 'IPv4'


def _same_nameserver(some, others):
    # whether a nameserver has addresses among both
    names = {server.observation.name for server in some}
    return any(server.observation.name in names for server in others)


def _differs(servers, value):
    # whether it's something else at another address of the same nameserver
    by_name = _grouped((s.observation.name, value(s)) for s in servers)
    return any(len(set(found)) > 1 for _, found in by_name)


def _scope(facts, servers):
    '''
    What something that's so for some servers can be said of.

    :return: 0 when they're all that the zone has, 1 when they're all but those
             that are left out because this host has no route to them, 2 when
             there are other nameservers, or may be, and 3 when one of them has
             another address that isn't among them. It's the index of what to
             say in :data:`~octodns_dnssec_verify.texts.EACH` and ``BY_SCOPE``.
    :rtype: int
    '''
    ids = {id(server) for server in (*servers, *facts.set_aside)}
    others = [server for server in facts.servers if id(server) not in ids]
    if _same_nameserver(servers, others):
        return 3
    # the parent can have nameservers that weren't seen when it's shared
    if others or not facts.complete or facts.observation.shared:
        return 2
    return 1 if facts.set_aside else 0


def _scopes(facts):
    # by what's known of the servers, see texts.SCOPES
    servers = facts.servers
    observation = facts.observation
    ret = {
        name: _scope(facts, found)
        for name, found in {
            'checked': [s for s in servers if s.signed is not None],
            'keys': [s for s in servers if s.observation.dnskey is not None],
            'ns': [s for s in servers if s.observation.ns is not None],
            'signed': [s for s in servers if s.signed],
            'unsigned': [s for s in servers if s.signed is False],
        }.items()
    }
    # what's said with it has which addresses it's about
    all_asked = not (
        observation.shared
        or observation.nameserver_errors
        or observation.budget_exhausted
        or any(s.status == UNCHECKED for s in observation.servers)
    )
    return {**ret, 'asked': 0 if all_asked else 2}


def _either(facts):
    # what's so of the zone, by the names in texts.EITHER
    problems = {ds.problem for ds in facts.ds or ()}
    # what a server fails for that depends on the DS record
    of_ds = {
        server.any_digest.reason
        for server in facts.servers
        if server.any_digest.outcome == FAILS
    } & {DNSKEY_SIGNATURE, NO_MATCHING_KEY}
    unsigned = [s.observation for s in facts.servers if s.signed is False]
    signed = [s for s in facts.servers if s.signed]
    checked = [s for s in facts.servers if s.signed is not None]
    keys_differ = _differs(signed, lambda s: frozenset(s.keys))
    no_keys = all(s.dnskey is not None and not s.dnskey.rrset for s in unsigned)
    scopes = _scopes(facts)
    if any(
        s.observation.dnskey and s.observation.dnskey.rrset
        for s in facts.servers
    ):
        provider_shows = 2
    else:
        # none that isn't known of may be signed
        provider_shows = int(
            bool(unsigned) and no_keys and scopes['unsigned'] in (0, 1)
        )
    return {
        'as_meant': no_keys,
        'digest_unchecked': bool(of_ds) and UNKNOWN_DIGEST_TYPE in problems,
        'keys_not_shared': keys_differ,
        # with one nameserver there's no other one to speak of
        'keys_only_ask': keys_differ and (1 if scopes['checked'] == 0 else 2),
        'keys_served': keys_differ,
        'no_check': FORBIDDEN_ALGORITHM in problems,
        'not_on_all': _differs(
            [s for s in facts.servers if s.observation.ns is not None],
            lambda s: frozenset(map(str, s.observation.ns.rrset or ())),
        ),
        'one_unsigned': _differs(checked, lambda s: s.signed),
        'or_unusable': any(
            s.observation.status == NO_ANSWER for s in facts.servers
        ),
        'provider_shows': provider_shows,
        'use_13': facts.ds == (),
        'use_sha256': facts.ds is not None,
    }


def _capital_at(template, start, words):
    # capitalized when that's where a sentence starts
    if start == 0 or template[:start].endswith('. '):
        return _capital(words)
    return words


class _Writer:
    '''
    Fills in one part of an explanation's text and keeps the terms it uses.
    '''

    def __init__(self, facts, **either):
        # either has what's only so for this part, see texts.EITHER
        self._terms = {}
        self._scopes = _scopes(facts)
        self._either = {**_either(facts), **either}

    @property
    def terms(self):
        return tuple(self._terms)

    def write(self, template, **values):
        # what's filled in comes last, it can't have any of the others
        def each(match):
            where, which, name = match.groups()
            scope = self._scopes[name]
            words = texts.EACH[scope].format(
                which=which, those=texts.SCOPES[name]
            )
            if where == 'on':
                where = texts.ON[scope]
            if where:
                words = f'{where} {words}'
            return _capital_at(template, match.start(), words)

        def by_facts(match):
            if match[1] in texts.EITHER:
                return texts.EITHER[match[1]][self._either[match[1]]]
            name, words = texts.BY_SCOPE[match[1]]
            return words[self._scopes[name]]

        def term(match):
            words, id = texts.TERMS[match[1]]
            self._terms[id] = True
            return _capital_at(template, match.start(), words)

        # these can have others in them
        while _WORDS_RE.search(template):
            template = _WORDS_RE.sub(by_facts, template)
        template = _EACH_RE.sub(each, template)
        return _TERM_RE.sub(term, template).format(**values)

    def is_so(self, name):
        # which of the words in texts.EITHER it is
        return self._either[name]

    def all_known(self, scope):
        # that there are no others that it isn't known of, nor any left out
        return self._scopes[scope] == 0

    def servers(self, observations, others=()):
        # by name with their addresses, others are names without any
        addresses = dict(
            _grouped((escaped_name(s.name), s.address) for s in observations)
        )
        names = [
            f'{name} ({escaped(", ".join(dict.fromkeys(found)))})'
            for name, found in addresses.items()
        ]
        names += [n for n in map(escaped_name, others) if n not in addresses]
        prefix = texts.NAMESERVER if len(names) == 1 else texts.NAMESERVERS
        return f'{prefix} {_join(names)}'

    def on_servers(self, template, observations, **values):
        servers = self.servers(observations)
        return self.write(template, Servers=_capital(servers), **values)

    def ds(self, template, ds, **values):
        rdata = ds.rdata
        text = texts.DS_RECORD.format(record=escaped(rdata.to_text()))
        return self.write(
            template,
            **{
                'ds': text,
                'Ds': _capital(text),
                'ds_tag': rdata.key_tag,
                'ds_algorithm': _number(rdata.algorithm, texts.ALGORITHMS),
                'ds_digest_type': _number(
                    rdata.digest_type, texts.DIGEST_TYPES
                ),
                **values,
            },
        )

    def key_problem(self, problem):
        return self.write(_lookup(texts.KEY_PROBLEMS, problem))


def _unseen(facts):
    # The servers whose keys weren't seen and the names of the nameservers that
    # may have more. Not what's left out because its nameserver answered at
    # another address.
    aside = {id(server) for server in facts.set_aside}
    return [
        server.observation
        for server in facts.servers
        if server.observation.dnskey is None and id(server) not in aside
    ], list(facts.observation.nameserver_errors)


def _why_unseen(facts, servers, names):
    # the names can have other addresses whose keys were seen
    seen = {
        server.name
        for server in facts.observation.servers
        if server.dnskey is not None
    }
    if seen & set(names):
        return texts.KEYS_NOT_ALL_SEEN
    if len({*names, *(server.name for server in servers)}) == 1:
        return texts.KEY_UNSEEN
    return texts.KEYS_UNSEEN


def _ds_state(writer, detail):
    # what a DS record is going by all servers whose keys were seen
    reasons = {server.reason for server in detail.servers}
    if reasons <= _WORKS:
        return texts.DS_WORKS
    if reasons & _WORKS:
        by_address = _same_nameserver(
            [s.server for s in detail.servers if s.reason in _WORKS],
            [s.server for s in detail.servers if s.reason not in _WORKS],
        )
        if reasons <= _WORKS | _MAY_WORK:
            return texts.DS_KNOWN_ON_SOME[by_address]
        return texts.DS_WORKS_ON_SOME[by_address]
    if reasons & _MAY_WORK:
        return texts.DS_MAY_WORK
    if reasons <= {NO_MATCHING_KEY, NO_DNSKEY}:
        return texts.DS_NO_KEY
    # another server can have another key with the same tag
    if reasons <= {DIGEST_MISMATCH, KEY_MISMATCH} and writer.all_known('keys'):
        return texts.DS_WRONG
    return texts.DS_FAILS


def _ds_on_servers(writer, detail):
    # A reason that names keys is about the ones that match the record's digest,
    # and those are the same wherever they're served.
    for reason, found in _grouped((s.reason, s) for s in detail.servers):
        keys = found[0].keys
        values = {}
        if keys:
            values['keys'] = _tags(keys)
            values['key_algorithm'] = _join(
                [
                    _number(algorithm, texts.ALGORITHMS)
                    for algorithm in sorted({key.algorithm for key in keys})
                ]
            )
        problems = sorted({key.problem for key in keys if key.problem})
        if problems:
            values['problem'] = _join([writer.key_problem(p) for p in problems])
        yield writer.ds(
            _lookup(texts.DS_ON_SERVERS, reason),
            detail.ds,
            servers=writer.servers([s.server.observation for s in found]),
            **values,
        )


def _ds_details(writer, finding, facts):
    unseen = _unseen(facts)
    for detail in finding.details:
        if not detail.servers:
            # it's not about where it is
            yield writer.ds(_lookup(texts.DS_REASONS, detail.reason), detail.ds)
            continue
        # all of it in one line, there can be others like it for other records
        text = [
            writer.ds(_ds_state(writer, detail), detail.ds),
            *_ds_on_servers(writer, detail),
        ]
        if any(unseen):
            text.append(
                writer.write(
                    texts.DS_UNSEEN,
                    servers=writer.servers(*unseen),
                    why=_why_unseen(facts, *unseen),
                )
            )
        yield ' '.join(text)


def _only_strongest(server):
    # it's not known to fail for resolvers that use any digest type
    return (
        server.any_digest.outcome != FAILS
        and server.strongest_digest.outcome == FAILS
    )


def _server_details(writer, finding, details):
    if finding.check == 'dnskey-consistent':
        for keys, servers in _grouped(
            (_tags(d.server.keys), d.server.observation) for d in details
        ):
            yield writer.on_servers(texts.KEYS_SERVED, servers, keys=keys)
        return
    reasons = texts.SERVER_REASONS[finding.check]
    for (reason, strongest), servers in _grouped(
        (
            (d.reason, finding.check == 'chain' and _only_strongest(d.server)),
            d.server.observation,
        )
        for d in details
    ):
        template = texts.STRONGEST_REASONS.get(reason) if strongest else None
        yield writer.on_servers(template or _lookup(reasons, reason), servers)


def _nameserver_details(writer, finding, details, observation):
    # those are told together, by NO_ROUTE_TO_FAMILY
    aside = {id(server) for server in observation.set_aside}
    at_addresses = []
    for detail in details:
        if detail.reason in (NOT_ON_ALL, ONLY_AT_PARENT, ONLY_IN_ZONE):
            yield writer.write(
                texts.NAMESERVER_REASONS[detail.reason],
                name=escaped_name(detail.name),
                servers=detail.listed_by and writer.servers(detail.listed_by),
            )
        elif detail.server is None:
            known = {server.name for server in observation.servers}
            yield writer.write(
                (
                    _lookup(texts.NAMESERVER_REASONS, detail.reason)
                    if detail.name in known
                    else texts.NAMESERVER_NOT_CHECKED
                ),
                name=escaped_name(detail.name),
                error=_error(observation.nameserver_errors[detail.name]),
            )
        elif id(detail.server) not in aside:
            at_addresses.append(
                ((detail.reason, _error(detail.server.error)), detail.server)
            )
    for (reason, error), servers in _grouped(at_addresses):
        yield writer.on_servers(
            _lookup(texts.NAMESERVER_REASONS, reason), servers, error=error
        )


def _key_details(writer, details):
    for (key, reason), servers in _grouped(
        ((d.key, d.reason), d.server.observation) for d in details
    ):
        yield writer.on_servers(
            texts.KEY_UNUSED,
            servers,
            keys=key.key_tag,
            problem=writer.key_problem(reason),
        )


def _signature_details(writer, details):
    for values, servers in _grouped(
        (
            (
                d.reason,
                d.rdtype,
                d.signature.key_tag,
                d.signature.algorithm,
                d.signature.inception,
                d.signature.expiration,
            ),
            d.server.observation,
        )
        for d in details
    ):
        reason, rdtype, key_tag, algorithm, inception, expiration = values
        kind = '[[dnskeys]]' if rdtype == dns.rdatatype.DNSKEY else '[[soa]]'
        yield writer.on_servers(
            _lookup(texts.SIGNATURE_REASONS, reason),
            servers,
            rdtype=writer.write(kind),
            keys=key_tag,
            algorithm=_number(algorithm, texts.ALGORITHMS),
            inception=_when(inception),
            expiration=_when(expiration),
        )


def _provider_details(writer, details):
    for detail in details:
        provider = quoted(detail.provider)
        if detail.error is None:
            yield writer.write(texts.PROVIDER_NOT_REPORTING, provider=provider)
        else:
            yield writer.write(
                texts.PROVIDER_ERROR,
                provider=provider,
                error=_error(detail.error),
            )


def _provider_key_details(writer, details):
    for (reason, key_tag, _, provider), servers in _grouped(
        ((d.reason, d.key_tag, d.algorithm, d.provider), d.server.observation)
        for d in details
    ):
        yield writer.on_servers(
            _lookup(texts.PROVIDER_KEY_REASONS, reason),
            servers,
            keys=key_tag,
            provider=None if provider is None else quoted(provider),
        )


def _details(writer, finding, facts):
    observation = facts.observation
    if finding.check == 'parent-ds':
        for ds in facts.ds or ():
            yield escaped(ds.rdata.to_text())
    if finding.check == 'delegation':
        error = observation.not_delegated
        if error is not None and not error.exists:
            yield writer.write(
                texts.NAME_DOESNT_EXIST, parent=escaped_name(error.parent)
            )
        elif error is None and observation.delegation is None:
            yield writer.write(
                texts.DELEGATION_ERROR,
                error=_error(observation.delegation_error),
            )
    # each check's details are all of one kind
    kind = type(finding.details[0]) if finding.details else None
    if kind is DsDetail:
        yield from _ds_details(writer, finding, facts)
    elif kind is ServerDetail:
        yield from _server_details(writer, finding, finding.details)
    elif kind is NameserverDetail:
        yield from _nameserver_details(
            writer, finding, finding.details, observation
        )
    elif kind is KeyDetail:
        yield from _key_details(writer, finding.details)
    elif kind is SignatureDetail:
        yield from _signature_details(writer, finding.details)
    elif kind is ProviderDetail:
        yield from _provider_details(writer, finding.details)
    elif kind is ProviderKeyDetail:
        yield from _provider_key_details(writer, finding.details)
    if finding.check == 'nameservers-answer':
        for family, servers in _grouped(
            (_family(server), server) for server in observation.servers
        ):
            if all(server.no_route for server in servers):
                yield writer.write(texts.NO_ROUTE_TO_FAMILY, family=family)
        if (
            observation.budget_exhausted
            and _nameservers_text(finding, observation) != texts.NOT_FINISHED
        ):
            yield writer.write(texts.TIME_RAN_OUT)


def _nameservers_text(finding, observation):
    # what the nameservers-answer check has one code for can have come about in
    # different ways, None when its own text does
    statuses = {server.status for server in observation.servers}
    if finding.code == NONE_ANSWERED:
        if not statuses:
            return texts.NO_ADDRESSES
        if statuses == {UNCHECKED}:
            return texts.NOT_FINISHED
        if LAME in statuses:
            return texts.NONE_SERVES
    if finding.code == SOME_FAILED and not statuses & {LAME, NO_ANSWER}:
        # some weren't asked, that says nothing about the nameserver
        return texts.FINDINGS[(finding.check, SOME_UNCHECKED)]
    return None


def _ds_use_unknown(facts):
    # whether it isn't known if the parent has a DS record that resolvers use
    if facts.ds is None:
        return True
    problems = {ds.problem for ds in facts.ds}
    return None not in problems and UNKNOWN_DIGEST_TYPE in problems


def _all_fail(finding):
    # whether every server in the details is one that validators reject, there
    # can be ones that aren't known to be, or that are fine
    if finding.check == 'chain':
        return all(
            isinstance(d, ServerDetail) and d.server.any_digest.outcome == FAILS
            for d in finding.details
        )
    return finding.check == 'nameservers-signed' or all(
        getattr(d, 'reason', None) in _NOT_SIGNED for d in finding.details
    )


def _none_fails(finding):
    # whether no DS record is known not to work on some server
    return all(
        found.reason in _WORKS | _MAY_WORK
        for detail in finding.details
        if isinstance(detail, DsDetail)
        for found in detail.servers
    )


def _finding(finding, facts):
    writer = _Writer(
        facts, listed=_all_fail(finding), none_fails=_none_fails(finding)
    )
    found = _lookup(texts.FINDINGS, (finding.check, finding.code))
    if finding.check == 'nameservers-answer':
        found = _nameservers_text(finding, facts.observation) or found
    summary, meaning = (found, '') if isinstance(found, str) else found
    if finding.code == SOME_DONT_WORK and not any(
        found.reason not in _WORKS | _MAY_WORK
        for detail in finding.details
        for found in detail.servers
    ):
        # it's only that there's one that resolvers don't use
        summary = texts.SOME_UNUSED
    if isinstance(meaning, dict):
        status = finding.status
        if UNKNOWN in meaning and _ds_use_unknown(facts):
            status = UNKNOWN
        meaning = _lookup(meaning, status)
    count = len(facts.ds or ())
    return FindingText(
        check=finding.check,
        status=finding.status,
        code=finding.code,
        title=_lookup(texts.FINDING_STATUSES, finding.status),
        summary=writer.write(
            summary, count=texts.DS_COUNT[count == 1].format(count=count)
        ),
        meaning=writer.write(meaning),
        # the same can be so for several reasons that read alike
        details=tuple(dict.fromkeys(_details(writer, finding, facts))),
        terms=writer.terms,
    )


def _closest(ds):
    # what reasons need that are about the closest DS record, see Verdict
    if ds is None:
        return {}
    return {
        'closest_tag': ds.rdata.key_tag,
        'closest_algorithm': _number(ds.rdata.algorithm, texts.ALGORITHMS),
    }


def _not_valid(findings):
    # What's known of records without a signature that's valid now, see
    # signature_valid in texts.EITHER.
    reasons = set()
    for finding in findings:
        if finding.code != NOT_CURRENT:
            continue
        for _, details in _grouped(
            ((id(d.server), d.rdtype), d) for d in finding.details
        ):
            found = {d.reason for d in details}
            # others that aren't valid do no harm next to one that is
            if not found & {CURRENT, EXPIRES_SOON}:
                reasons |= found
    if not reasons:
        return 0
    return {EXPIRED: 1, NOT_YET_VALID: 2}.get(
        next(iter(reasons)) if len(reasons) == 1 else None, 3
    )


def _verdict(evaluation):
    verdict, facts = evaluation.verdict, evaluation.facts
    writer = _Writer(facts, signature_valid=_not_valid(evaluation.findings))
    reasons = verdict.reasons
    first = (verdict.status, *reasons[:1])
    if first in texts.VERDICTS:
        summary = texts.VERDICTS[first]
        reasons = reasons[1:]
    else:
        summary = _lookup(texts.VERDICTS, (verdict.status, None))
    values = {
        'family': facts.observation.unreachable_family,
        **_closest(verdict.closest),
    }
    more = []
    if verdict.status == PENDING and evaluation.first_ds is None:
        more.append(writer.write(texts.NO_FIRST_DS))
    return VerdictText(
        status=verdict.status,
        reasons=verdict.reasons,
        title=_lookup(texts.STATUSES, verdict.status),
        summary=writer.write(summary),
        details=(
            *(
                writer.write(_lookup(texts.VERDICT_REASONS, reason), **values)
                for reason in reasons
            ),
            *more,
        ),
        terms=writer.terms,
    )


def _blockers(writer, blockers):
    # Those that only differ in the servers are told once: first together with
    # all that a server doesn't get along with, then the servers that have the
    # same ones. What it doesn't get along with on its own is something else.
    # The same one twice is told once.
    # Facts can't be keys, they are by their id.
    facts = {id(f): f for b in blockers for f in (b.ds, b.server, b.keys_from)}
    by_server = _grouped(
        dict.fromkeys(
            (
                (b.reason, id(b.ds), id(b.server), b.keys_from is None),
                id(b.keys_from),
            )
            for b in blockers
        )
    )
    for (reason, ds, keys_from), servers in _grouped(
        ((reason, ds, tuple(others)), server)
        for (reason, ds, server, _), others in by_server
    ):
        ds = facts[ds]
        servers = [facts[server] for server in servers]
        keys_from = [facts[server] for server in keys_from]
        template = _lookup(texts.BLOCKERS, reason)
        values = {}
        if servers != [None]:
            text = writer.servers([s.observation for s in servers])
            values['Servers'] = _capital(text)
        if keys_from != [None]:
            values['keys_from'] = writer.servers(
                [s.observation for s in keys_from]
            )
            if reason != KEYS_NOT_SHARED:
                template += ' ' + texts.WITH_KEYS_FROM
            elif ds is not None:
                template += ' ' + texts.FOR_ALGORITHM
        if ds is None:
            yield writer.write(template, **values)
        else:
            yield writer.ds(template, ds, **values)


def _provider_blockers(writer, blockers):
    for blocker in blockers:
        yield writer.write(
            _lookup(texts.PROVIDER_BLOCKERS, blocker.reason),
            provider=', '.join(
                map(quoted, (blocker.provider, *blocker.others))
            ),
            error=_error(blocker.error),
        )


def _any_ds_needs(writer, evaluation, reasons):
    # What's in the way when there's no DS record to look at: what the verdict
    # has against the one that's closest. When there's nothing it depends on
    # which one is published. By reason.
    verdict, facts = evaluation.verdict, evaluation.facts
    if facts.ds is None:
        # it isn't about that then, but it would be if the parent has none
        verdict = evaluate(facts.observation, (), facts.now).verdict
    if verdict.status != PENDING:
        return {}
    return {
        reason: writer.write(
            _lookup(texts.VERDICT_REASONS, reason), **_closest(verdict.closest)
        )
        for reason in verdict.reasons
        if reason not in reasons | _OF_ZONE
    }


def _first_ds(evaluation):
    first_ds, facts = evaluation.first_ds, evaluation.facts
    of_providers = [
        b for b in first_ds.blockers if isinstance(b, ProviderBlocker)
    ]
    blockers = [b for b in first_ds.blockers if b not in of_providers]
    if facts.observation.delegation is None:
        # that goes without saying, in the reasons too
        blockers = [b for b in blockers if b.reason != INCOMPLETE]
    reasons = {b.reason for b in blockers}
    writer = _Writer(
        facts,
        nothing_else=reasons == {SHARED_DELEGATION},
        signature_valid=_not_valid(evaluation.findings),
    )
    details = [
        *_provider_blockers(writer, of_providers),
        *_blockers(writer, blockers),
    ]
    needs = {}
    if not first_ds.candidates:
        needs = _any_ds_needs(writer, evaluation, reasons)
    # that nothing was found that has to be put right
    unknown = (
        not of_providers
        and not needs
        and reasons <= {DS_UNKNOWN, NO_CANDIDATES, SHARED_DELEGATION}
    )
    if first_ds.go:
        summary, meaning = texts.FIRST_DS_GO
    elif not first_ds.candidates and writer.is_so('provider_shows') == 1:
        summary, meaning = texts.FIRST_DS_UNSIGNED
    elif unknown and SHARED_DELEGATION in reasons:
        summary, meaning = texts.FIRST_DS_SHARED
    elif unknown and NO_CANDIDATES in reasons:
        summary, meaning = texts.FIRST_DS_NOT_GIVEN
    else:
        summary, meaning = texts.FIRST_DS_BLOCKED
    one = len(first_ds.candidates) == 1
    return FirstDsText(
        go=first_ds.go,
        reasons=tuple(
            sorted({b.reason for b in (*of_providers, *blockers)} | {*needs})
        ),
        summary=writer.write(summary, these=texts.THESE[one]),
        meaning=writer.write(meaning, ones=texts.ONES[one]),
        records=tuple(
            escaped(ds.rdata.to_text()) for ds in first_ds.candidates
        ),
        details=tuple(dict.fromkeys((*details, *needs.values()))),
        notes=tuple(
            writer.write(
                _lookup(texts.VERDICT_REASONS, note),
                family=facts.observation.unreachable_family,
            )
            for note in first_ds.notes
        ),
        terms=writer.terms,
    )


def explain(evaluation):
    '''
    Put what's known of a zone in words. When the parent has DS records that's
    only what they are, not what to do about them.

    :param evaluation: What's known, as
                       :func:`~octodns_dnssec_verify.verdict.evaluate` returns
                       it. One that's put together in another way can lack what
                       its reasons need, that isn't supported.
    :type evaluation: Evaluation

    :rtype: Explanation
    '''
    facts = evaluation.facts
    return Explanation(
        zone=escaped_name(facts.observation.zone_name),
        verdict=_verdict(evaluation),
        findings=tuple(_finding(f, facts) for f in evaluation.findings),
        first_ds=(
            None if evaluation.first_ds is None else _first_ds(evaluation)
        ),
    )


def glossary(*parts):
    '''
    What the words mean that some parts of an explanation use, those that are
    shown.

    :param parts: The parts.
    :type parts: iterable of VerdictText, FindingText or FirstDsText

    :return: Each term once, in the order that they show up.
    :rtype: tuple[Term, ...]
    '''
    ids = dict.fromkeys(id for part in parts for id in part.terms)
    return tuple(Term(*texts.GLOSSARY[id]) for id in ids)
