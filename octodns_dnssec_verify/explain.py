#
# Puts what's known of a zone in words, for people who aren't DNSSEC experts.
# The words themselves are in texts, no other module has any for users.
#

import re
from dataclasses import dataclass
from datetime import datetime, timezone

import dns.rdatatype

from . import texts
from .checks import (
    NOT_ON_ALL,
    ONLY_AT_PARENT,
    ONLY_IN_ZONE,
    SHARED_UNSEEN,
    WORKS_ON_SOME,
    DsDetail,
    KeyDetail,
    NameserverDetail,
    ServerDetail,
    SignatureDetail,
)
from .observe import UNCHECKED
from .provider import ProviderDetail, ProviderKeyDetail
from .verdict import INCOMPLETE, KEYS_NOT_SHARED

_TERM_RE = re.compile(r'\[\[(\w+)\]\]')
_SEP_FLAG = 1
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


def _untrusted(text):
    '''
    Text that came from the DNS or quotes it, with everything that could do
    something to a terminal or a log escaped the way it is in names.
    '''

    def escape(c):
        if ord(c) < 256:
            return f'\\{ord(c):03d}'
        return f'\\u{ord(c):04x}' if ord(c) < 0x10000 else f'\\U{ord(c):08x}'

    return ''.join(c if c.isprintable() else escape(c) for c in str(text))


def _error(error):
    text = _untrusted(error or 'the reason isn\'t known').rstrip('.')
    return text if len(text) <= _MAX_ERROR else f'{text[:_MAX_ERROR]}...'


def _join(items):
    *rest, last = items
    return f'{", ".join(rest)} and {last}' if rest else last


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
    return table.get(key) or f'There\'s no explanation for this: {key}.'


def _family(server):
    return 'IPv6' if ':' in server.address else 'IPv4'


class _Writer:
    '''
    Fills in one part of an explanation's text and keeps the terms it uses.
    '''

    def __init__(self, observation):
        self._terms = {}
        by_family = _grouped((_family(s), s) for s in observation.servers)
        #: The ones that this host has no route to any of the nameservers'
        #: addresses in.
        self.unreachable = [
            family
            for family, servers in by_family
            if all(server.no_route for server in servers)
        ]

    @property
    def terms(self):
        return tuple(self._terms)

    def write(self, template, **values):
        # the terms first, what's filled in can't have any
        def term(match):
            words, id = texts.TERMS[match[1]]
            self._terms[id] = True
            start = match.start()
            if start == 0 or template[:start].endswith('. '):
                return _capital(words)
            return words

        return _TERM_RE.sub(term, template).format(**values)

    def servers(self, observations):
        # by name with their addresses, those of a family that can't be reached
        # aren't worth listing each time
        addresses = {}
        families = []
        for server in observations:
            family = _family(server)
            if family not in self.unreachable:
                name = _untrusted(server.name)
                addresses.setdefault(name, []).append(server.address)
            elif family not in families:
                families.append(family)
        names = [
            f'{name} ({_untrusted(", ".join(dict.fromkeys(found)))})'
            for name, found in addresses.items()
        ]
        items = [
            *names,
            *(f'the nameservers\' {family} addresses' for family in families),
        ]
        prefix = {0: '', 1: 'nameserver '}.get(len(names), 'nameservers ')
        return prefix + _join(items)

    def on_servers(self, template, observations, **values):
        servers = self.servers(observations)
        return self.write(template, Servers=_capital(servers), **values)

    def ds(self, template, ds, **values):
        rdata = ds.rdata
        text = f'the DS record {_untrusted(rdata.to_text())}'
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


def _ds_details(writer, details):
    for detail in details:
        keys = [match.key for match in detail.matches]
        values = {}
        if keys:
            algorithms = sorted({key.algorithm for key in keys})
            values = {
                'keys': _tags(keys),
                'key_algorithm': _join(
                    [_number(a, texts.ALGORITHMS) for a in algorithms]
                ),
            }
            problems = dict.fromkeys(k.problem for k in keys if k.problem)
            if problems:
                values['problem'] = _join(
                    [writer.key_problem(problem) for problem in problems]
                )
        line = writer.ds(
            _lookup(texts.DS_REASONS, detail.reason), detail.ds, **values
        )
        if detail.reason == WORKS_ON_SOME and not any(
            key.flags & _SEP_FLAG for key in keys
        ):
            line += ' ' + writer.write(texts.WITHOUT_SEP)
        yield line
        failing = _grouped(
            (f.reason, f.server.observation) for f in detail.failing
        )
        # not when that's what it is everywhere
        if {reason for reason, _ in failing} != {detail.reason}:
            for reason, servers in failing:
                yield writer.on_servers(
                    _lookup(texts.DS_ON_SERVERS, reason), servers
                )


def _server_details(writer, finding, details):
    if finding.check == 'dnskey-consistent':
        for keys, servers in _grouped(
            (_tags(d.server.keys), d.server.observation) for d in details
        ):
            yield writer.on_servers(texts.KEYS_SERVED, servers, keys=keys)
        return
    reasons = texts.SERVER_REASONS[finding.check]
    for reason, servers in _grouped(
        (d.reason, d.server.observation) for d in details
    ):
        yield writer.on_servers(_lookup(reasons, reason), servers)


def _nameserver_details(writer, finding, details, observation):
    at_addresses = []
    for detail in details:
        if detail.reason in (NOT_ON_ALL, ONLY_AT_PARENT, ONLY_IN_ZONE):
            yield writer.write(
                texts.NAMESERVER_REASONS[detail.reason],
                name=_untrusted(detail.name),
                servers=detail.listed_by and writer.servers(detail.listed_by),
            )
        elif finding.check == 'delegation':
            yield writer.write(
                texts.PARENT_NAMESERVER,
                name=_untrusted(detail.name),
                error=_error(observation.parent_errors[detail.name]),
            )
        elif detail.server is None:
            yield writer.write(
                _lookup(texts.NAMESERVER_REASONS, detail.reason),
                name=_untrusted(detail.name),
                error=_error(observation.nameserver_errors[detail.name]),
            )
        elif _family(detail.server) not in writer.unreachable:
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
        provider = _untrusted(detail.provider)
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
            provider=provider and _untrusted(provider),
        )


def _details(writer, finding, facts):
    observation = facts.observation
    if finding.check == 'parent-ds':
        for ds in facts.ds or ():
            yield _untrusted(ds.rdata.to_text())
    if finding.check == 'delegation':
        error = observation.not_delegated
        if error is not None and not error.exists:
            yield writer.write(
                texts.NAME_DOESNT_EXIST, parent=_untrusted(error.parent)
            )
        elif error is None and observation.delegation is None:
            yield writer.write(
                texts.DELEGATION_ERROR,
                error=_error(str(observation.delegation_error)),
            )
    if finding.code == SHARED_UNSEEN:
        delegation = observation.delegation
        if not delegation.parent_delegated:
            yield writer.write(texts.PARENT_DELEGATION)
        address = delegation.answered_by
        if address and address not in {s.address for s in observation.servers}:
            yield writer.write(texts.ANSWERED_BY, address=_untrusted(address))
    # each check's details are all of one kind
    kind = type(finding.details[0]) if finding.details else None
    if kind is DsDetail:
        yield from _ds_details(writer, finding.details)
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
        for family in writer.unreachable:
            yield writer.write(texts.NO_ROUTE_TO_FAMILY, family=family)
        if observation.budget_exhausted and not _none_asked(observation):
            yield writer.write(texts.TIME_RAN_OUT)


def _none_asked(observation):
    return {server.status for server in observation.servers} == {UNCHECKED}


def _finding(finding, facts):
    writer = _Writer(facts.observation)
    found = _lookup(texts.FINDINGS, (finding.check, finding.code))
    summary, meaning = (found, '') if isinstance(found, str) else found
    if finding.check == 'nameservers-answer' and _none_asked(facts.observation):
        summary, meaning = texts.NOT_ASKED
    if isinstance(meaning, dict):
        meaning = _lookup(meaning, finding.status)
    count = len(facts.ds or ())
    return FindingText(
        check=finding.check,
        status=finding.status,
        code=finding.code,
        title=_lookup(texts.FINDING_STATUSES, finding.status),
        summary=writer.write(
            summary, count=f'{count} DS record{"" if count == 1 else "s"}'
        ),
        meaning=writer.write(meaning),
        # the same can be so for several reasons that read alike
        details=tuple(dict.fromkeys(_details(writer, finding, facts))),
        terms=writer.terms,
    )


def _verdict(verdict, facts):
    writer = _Writer(facts.observation)
    reasons = verdict.reasons
    first = (verdict.status, *reasons[:1])
    if first in texts.VERDICTS:
        summary = texts.VERDICTS[first]
        reasons = reasons[1:]
    else:
        summary = _lookup(texts.VERDICTS, (verdict.status, None))
    values = {'family': facts.observation.unreachable_family}
    if verdict.closest is not None:
        rdata = verdict.closest.rdata
        values['closest_tag'] = rdata.key_tag
        values['closest_algorithm'] = _number(rdata.algorithm, texts.ALGORITHMS)
    return VerdictText(
        status=verdict.status,
        reasons=verdict.reasons,
        title=_lookup(texts.STATUSES, verdict.status),
        summary=writer.write(summary),
        details=tuple(
            writer.write(_lookup(texts.VERDICT_REASONS, reason), **values)
            for reason in reasons
        ),
        terms=writer.terms,
    )


def _blockers(writer, blockers):
    # Those that only differ in the servers are told once: first together with
    # all that a server doesn't get along with, then the servers that have the
    # same ones. Facts can't be keys, they are by their id.
    facts = {id(f): f for b in blockers for f in (b.ds, b.server, b.keys_from)}
    by_server = _grouped(
        ((b.reason, id(b.ds), id(b.server)), id(b.keys_from)) for b in blockers
    )
    for (reason, ds, keys_from), servers in _grouped(
        ((reason, ds, tuple(others)), server)
        for (reason, ds, server), others in by_server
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


def _first_ds(first_ds, facts):
    writer = _Writer(facts.observation)
    blockers = first_ds.blockers
    if facts.observation.delegation is None:
        # that goes without saying
        blockers = [b for b in blockers if b.reason != INCOMPLETE]
    summary, meaning = (
        texts.FIRST_DS_GO if first_ds.go else texts.FIRST_DS_BLOCKED
    )
    one = len(first_ds.candidates) == 1
    return FirstDsText(
        go=first_ds.go,
        summary=writer.write(
            summary, these='this DS record' if one else 'these DS records'
        ),
        meaning=writer.write(meaning),
        records=tuple(
            _untrusted(ds.rdata.to_text()) for ds in first_ds.candidates
        ),
        details=tuple(dict.fromkeys(_blockers(writer, blockers))),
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

    :param evaluation: What's known, see
                       :func:`~octodns_dnssec_verify.verdict.evaluate`.
    :type evaluation: Evaluation

    :rtype: Explanation
    '''
    facts = evaluation.facts
    first_ds = evaluation.first_ds
    return Explanation(
        zone=_untrusted(facts.observation.zone_name),
        verdict=_verdict(evaluation.verdict, facts),
        findings=tuple(_finding(f, facts) for f in evaluation.findings),
        first_ds=None if first_ds is None else _first_ds(first_ds, facts),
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
