#
#
#

from contextlib import contextmanager
from unittest.mock import patch

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.resolver
import dns.rrset


def rrset(owner, rdtype, *values, ttl=3600):
    return dns.rrset.from_text(owner, ttl, 'IN', rdtype, *values)


def dns_referral(cut, nameservers, glue=None):
    '''
    The parts of a referral to ``cut``'s ``nameservers``, a list of names,
    for :class:`FakeAuthoritativeServers`. ``glue`` maps a nameserver's name
    to its addresses.
    '''
    additional = []
    for name, addresses in (glue or {}).items():
        v4 = [a for a in addresses if ':' not in a]
        v6 = [a for a in addresses if ':' in a]
        if v4:
            additional.append(rrset(name, 'A', *v4))
        if v6:
            additional.append(rrset(name, 'AAAA', *v6))
    return {
        'authority': [rrset(cut, 'NS', *nameservers)],
        'additional': additional,
    }


class FakeAuthoritativeServers(object):
    '''
    Stands in for ``dns.query.udp`` and ``dns.query.tcp``, answering each
    query with a real ``dns.message`` response built for it.

    ``replies`` maps ``(address, qname, rdtype)`` to the reply: an exception
    to raise, or a dict of the response's parts, any of ``rcode`` (default
    NOERROR), ``aa`` (default False), ``tc`` (default False, True only
    truncates the UDP response, TCP gets it all), ``answer``, ``authority``
    and ``additional``, lists of rrsets. A list has the replies to the same
    query in turn. A query without a reply, or with None, times out.
    Each query is recorded in ``asked`` as ``(protocol, address, qname,
    rdtype)`` and the messages themselves in ``queries``.
    '''

    def __init__(self, replies):
        self.replies = {
            (address, qname.lower(), rdtype): (
                # a copy, they're removed as they're used
                list(reply)
                if isinstance(reply, list)
                else reply
            )
            for (address, qname, rdtype), reply in replies.items()
        }
        self.asked = []
        self.queries = []

    def _reply(self, protocol, query, where):
        question = query.question[0]
        qname = question.name.to_text().lower()
        rdtype = dns.rdatatype.to_text(question.rdtype)
        self.asked.append((protocol, where, qname, rdtype))
        self.queries.append(query)
        reply = self.replies.get((where, qname, rdtype))
        if isinstance(reply, list):
            reply = reply.pop(0) if reply else None
        if reply is None:
            raise dns.exception.Timeout(timeout=3)
        if isinstance(reply, BaseException):
            raise reply
        if protocol == 'udp' and reply.get('tc'):
            raise dns.message.Truncated()
        response = dns.message.make_response(query)
        response.set_rcode(reply.get('rcode', dns.rcode.NOERROR))
        if reply.get('aa'):
            response.flags |= dns.flags.AA
        for section in ('answer', 'authority', 'additional'):
            getattr(response, section).extend(reply.get(section, []))
        # through the wire format, as dns.query returns it
        return dns.message.from_wire(response.to_wire())

    def udp(self, query, where, timeout=None, raise_on_truncation=False):
        assert raise_on_truncation
        return self._reply('udp', query, where)

    def tcp(self, query, where, timeout=None):
        return self._reply('tcp', query, where)

    @contextmanager
    def patch(self):
        with (
            patch('dns.query.udp', side_effect=self.udp),
            patch('dns.query.tcp', side_effect=self.tcp),
        ):
            yield self


def fake_resolve(answers):
    '''
    A dns.resolver.resolve side_effect answering from ``answers``, a dict of
    ``(qname, rdtype)`` to a list of RDATA text, or an exception to raise. A
    question without an answer gets NXDOMAIN. The rdtype may be given as text
    or a dns.rdatatype. A ``CNAME`` for the name is followed, as a resolver
    does.
    '''

    def resolve(qname, rdtype):
        qname = str(qname).lower()
        rdtype = dns.rdatatype.to_text(dns.rdatatype.RdataType.make(rdtype))
        query = dns.message.make_query(qname, rdtype)
        response = dns.message.make_response(query, recursion_available=True)
        owner = qname
        if (owner, 'CNAME') in answers:
            (target,) = answers[(owner, 'CNAME')]
            response.answer.append(rrset(owner, 'CNAME', target))
            owner = target
        answer = answers.get((owner, rdtype))
        if answer is None:
            raise dns.resolver.NXDOMAIN(qnames=[dns.name.from_text(qname)])
        if isinstance(answer, BaseException):
            raise answer
        response.answer.append(rrset(owner, rdtype, *answer))
        question = query.question[0]
        return dns.resolver.Answer(
            question.name,
            question.rdtype,
            question.rdclass,
            # through the wire format, as a resolver's response comes
            dns.message.from_wire(response.to_wire()),
        )

    return resolve
