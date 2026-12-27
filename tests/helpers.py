#
#
#

import warnings
from contextlib import contextmanager
from random import Random
from unittest.mock import patch

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdata
import dns.rdatatype
import dns.resolver
import dns.rrset
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.utils import CryptographyDeprecationWarning

with warnings.catch_warnings():
    # it refers to deprecated parts of cryptography
    warnings.simplefilter('ignore')
    import dns.dnssec

# A signed zone, signed.tests., generated once with a throwaway script using
# dnspython 2.9.2 and cryptography: two new ECDSA P-256 (algorithm 13) keys
# made with dns.dnssec.make_dnskey, a KSK (flags 257) and a ZSK (256), and
# dns.dnssec.sign signing the DNSKEY RRset with each of them and the SOA RRset
# below with the ZSK, all with the TTL 3600, inception 2026-01-01 00:00 and
# expiration 2026-01-31 00:00 UTC. The private keys were thrown away. Pass a
# time in between as the checks' now so tests don't age.
KSK_TEXT = (
    '257 3 13 jBG87dYueqkMwk/UP9ELGx5KCm4K3l5T '
    'VKCF6Uv/y4MMl/xRWfiJelKGGC5/96fx lKJpK11hjBWdlNciEc9Gcg=='
)
ZSK_TEXT = (
    '256 3 13 uHiS+2QQ8ttkUZGQGkazEpAX9+hWhh0w '
    'm801UVFaVP0NEI8+8P5t8B7pqyqEm/oM RPCWmgL2Njio7hZLjDVbTg=='
)
SIGNED_SOA = (
    'ns1.signed.tests. hostmaster.signed.tests. 1 7200 900 1209600 3600'
)
DNSKEY_RRSIG_KSK = (
    'DNSKEY 13 2 3600 20260131000000 20260101000000 64661 signed.tests. '
    '2pu75Kf9UKwnQCtVpbqs5O/vaYTC5Ggj Yb77hbg4Z92QgYARvGZ1d7jn7g88/nTB '
    '9Q/7MJXaMn0tv8DUgbe40g=='
)
DNSKEY_RRSIG_ZSK = (
    'DNSKEY 13 2 3600 20260131000000 20260101000000 56390 signed.tests. '
    'veLN3t/h0h2SQc3NdM7TepLI+xnoaeu7 0GKRz2BeKDPbWzxFWyhA9z3rzihICI0P '
    'UkOaQpx+OXeU1KdVGNU3oQ=='
)
SOA_RRSIG_ZSK = (
    'SOA 13 2 3600 20260131000000 20260101000000 56390 signed.tests. '
    'XYjGHIp2BXPmgQgqUrXP1z9Vt3TefkXX IchsN17EDdZwanXHXPpE2jBUrKY4PFot '
    'tGp7EwcQio4AHLw9pHVBPg=='
)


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
    truncates the UDP response, TCP gets it all), ``tcp_error`` (an
    exception the TCP retry raises), ``tcp_tc`` (the TCP response has the
    truncated flag too), ``answer``, ``authority`` and
    ``additional``, lists of rrsets. A list has the replies to the same query
    in turn. A query without a reply, or with None, times out.
    Each query is recorded in ``asked`` as ``(protocol, address, qname,
    rdtype)``, the messages themselves in ``queries`` and their timeouts in
    ``timeouts``. ``on_ask``, when given, is called with each one's timeout,
    e.g. to move a fake clock.
    '''

    def __init__(self, replies, on_ask=None):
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
        self.timeouts = []
        self.on_ask = on_ask

    def _reply(self, protocol, query, where, timeout):
        question = query.question[0]
        qname = question.name.to_text().lower()
        rdtype = dns.rdatatype.to_text(question.rdtype)
        self.asked.append((protocol, where, qname, rdtype))
        self.queries.append(query)
        self.timeouts.append(timeout)
        if self.on_ask:
            self.on_ask(timeout)
        reply = self.replies.get((where, qname, rdtype))
        if isinstance(reply, list):
            reply = reply.pop(0) if reply else None
        if reply is None:
            raise dns.exception.Timeout(timeout=3)
        if isinstance(reply, BaseException):
            raise reply
        if protocol == 'udp' and reply.get('tc'):
            raise dns.message.Truncated()
        if protocol == 'tcp' and reply.get('tcp_error'):
            raise reply['tcp_error']
        response = dns.message.make_response(query)
        if protocol == 'tcp' and reply.get('tcp_tc'):
            response.flags |= dns.flags.TC
        response.set_rcode(reply.get('rcode', dns.rcode.NOERROR))
        if reply.get('aa'):
            response.flags |= dns.flags.AA
        for section in ('answer', 'authority', 'additional'):
            getattr(response, section).extend(reply.get(section, []))
        # through the wire format, as dns.query returns it
        return dns.message.from_wire(response.to_wire())

    def udp(self, query, where, timeout=None, raise_on_truncation=False):
        assert raise_on_truncation
        return self._reply('udp', query, where, timeout)

    def tcp(self, query, where, timeout=None):
        return self._reply('tcp', query, where, timeout)

    @contextmanager
    def patch(self):
        with (
            patch('dns.query.udp', side_effect=self.udp),
            patch('dns.query.tcp', side_effect=self.tcp),
        ):
            yield self


def zone_server_replies(
    address,
    zone_name,
    ns=(),
    soa=SIGNED_SOA,
    soa_rrsigs=(),
    dnskeys=(),
    dnskey_rrsigs=(),
    **kwargs,
):
    '''
    The replies, for :class:`FakeAuthoritativeServers`, of one of a zone's
    nameservers at ``address`` to the SOA, DNSKEY and NS queries about the
    zone: authoritative answers with the given records and signatures, RDATA
    text. ``soa`` is None for no SOA. ``kwargs`` are added to every reply,
    e.g. ``aa=False``.
    '''

    def reply(*rrsets):
        return {
            'aa': True,
            'answer': [r for r in rrsets if r is not None],
            **kwargs,
        }

    def maybe(rdtype, values):
        return rrset(zone_name, rdtype, *values) if values else None

    return {
        (address, zone_name, 'SOA'): reply(
            maybe('SOA', soa and [soa]), maybe('RRSIG', soa_rrsigs)
        ),
        (address, zone_name, 'DNSKEY'): reply(
            maybe('DNSKEY', dnskeys), maybe('RRSIG', dnskey_rrsigs)
        ),
        (address, zone_name, 'NS'): reply(maybe('NS', ns)),
    }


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


_NEW_PRIVATE_KEY = {
    13: lambda: ec.generate_private_key(ec.SECP256R1()),
    14: lambda: ec.generate_private_key(ec.SECP384R1()),
    15: ed25519.Ed25519PrivateKey.generate,
    16: ed448.Ed448PrivateKey.generate,
}


@contextmanager
def _without_dsa_warnings():
    # dnspython before 2.4 looks at cryptography's deprecated DSA classes each
    # time it makes a DNSKEY or signs, not only as it's imported. Nothing here
    # uses DSA.
    with warnings.catch_warnings():
        warnings.simplefilter('ignore', CryptographyDeprecationWarning)
        yield


def make_dnskey(private_key, algorithm=13, flags=257):
    '''
    The DNSKEY rdata for a private key.
    '''
    with _without_dsa_warnings():
        return dns.dnssec.make_dnskey(
            private_key.public_key(), algorithm, flags
        )


def _new_key(algorithm, flags):
    if algorithm in _NEW_PRIVATE_KEY:
        private = _NEW_PRIVATE_KEY[algorithm]()
    else:
        private = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    return private, make_dnskey(private, algorithm, flags)


# Tests mostly rely on key tags telling keys apart, and they needn't. With
# random keys that would fail once in a while.
_USED_KEY_TAGS = {
    1234,
    12345,
    *(
        dns.dnssec.key_id(dns.rdata.from_text('IN', 'DNSKEY', text))
        for text in (KSK_TEXT, ZSK_TEXT)
    ),
}


def make_key(algorithm=13, flags=257):
    '''
    A new key pair, the private key and its DNSKEY rdata, with a key tag that
    no other one from here nor a fixed one has.
    '''
    while True:
        new = _new_key(algorithm, flags)
        tag = dns.dnssec.key_id(new[1])
        if tag not in _USED_KEY_TAGS:
            _USED_KEY_TAGS.add(tag)
            return new


def colliding_keys():
    '''
    Two key signing keys with the same algorithm and key tag. RFC 4034
    appendix B allows that, a few hundred keys find a pair. No key from
    :func:`make_key` has that key tag.
    '''
    seen = {}
    while True:
        new = _new_key(13, 257)
        tag = dns.dnssec.key_id(new[1])
        if tag in seen:
            _USED_KEY_TAGS.add(tag)
            return seen[tag], new
        if tag not in _USED_KEY_TAGS:
            seen[tag] = new


def lookalike_keys(key, count):
    '''
    DNSKEY rdatas with the same algorithm, flags and key tag as a key from
    :func:`make_key`, sorted. A key tag is a sum over 16 bit words, so putting
    those in another order keeps it. They aren't keys anything can sign with.
    '''
    public_key = key[1].key
    words = [public_key[i : i + 2] for i in range(0, len(public_key), 2)]
    shuffle = Random(50387).shuffle
    ret = set()
    while len(ret) < count:
        shuffle(words)
        ret.add(key[1].replace(key=b''.join(words)))
    return sorted(ret - {key[1]})


def ds_for(zone_name, key, digest_type=2):
    '''
    The text of the DS record for a key from :func:`make_key`.
    '''
    return dns.dnssec.make_ds(
        zone_name,
        key[1],
        {1: 'SHA1', 2: 'SHA256', 4: 'SHA384'}[digest_type],
        # SHA-1 as well
        policy=dns.dnssec.allow_all_policy,
    ).to_text()


def sign(rrset_, key, inception, expiration, signer=None):
    '''
    The text of the signature of an rrset by a key from :func:`make_key`, with
    the rrset's name as the signer's unless there's another one.
    '''
    with _without_dsa_warnings():
        return dns.dnssec.sign(
            rrset_,
            key[0],
            signer or rrset_.name,
            key[1],
            inception=inception,
            expiration=expiration,
        ).to_text()
