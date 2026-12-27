#
# Works out how validating resolvers see a zone from what was observed
#

import warnings
from collections import defaultdict
from dataclasses import dataclass, replace
from hashlib import sha1, sha256, sha384
from struct import error as StructError

import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
from cryptography.exceptions import (
    UnsupportedAlgorithm as CryptographyUnsupportedAlgorithm,
)
from cryptography.utils import CryptographyDeprecationWarning
from dns.rdtypes.ANY.DNSKEY import DNSKEY
from dns.rdtypes.ANY.DS import DS

from .observe import ServerObservation, ZoneObservation

with warnings.catch_warnings():
    # dnspython refers to cryptography's deprecated DSA classes as it's
    # imported, that would fail anything that treats warnings as errors
    warnings.simplefilter('ignore', CryptographyDeprecationWarning)
    import dns.dnssec

#: The key algorithms validators are taken to support: RSA with SHA-256 and
#: SHA-512, ECDSA and EdDSA. DS records for others are disregarded (RFC 6840
#: section 5.2), and so are their keys and signatures.
SUPPORTED_ALGORITHMS = frozenset((8, 10, 13, 14, 15, 16))
#: RSASHA1 and RSASHA1-NSEC3-SHA1. RFC 9905 section 2 has the operators of
#: validating resolvers treat them as unsupported, so that's how they're
#: judged. Many resolvers do still validate them, how those see a zone isn't
#: worked out.
FORBIDDEN_ALGORITHMS = frozenset((5, 7))

# Limits on the signature checks made for each RRset a server serves. A zone can
# have many keys that share a key tag and many signatures with it, and checking
# every combination is a lot of work (KeyTrap, CVE-2023-50387). Resolvers have
# limited it since: Unbound to 8 checks an RRset, BIND to 16 a fetch and
# PowerDNS Recursor to 2 keys that share a key tag. What isn't checked for
# these is never taken for valid or invalid.
#: The signatures that are checked, current ones first. Those that no usable key
#: has the key tag and algorithm of don't take a check and don't count.
MAX_SIGNATURES = 8
#: The keys that each one is checked with.
MAX_KEYS = 2

# The DS digest types that can be computed, a higher number is a stronger one
_DIGESTS = {1: sha1, 2: sha256, 4: sha384}
_SHA1_DIGEST = 1

# The exact lengths of the public keys of the ECDSA algorithms (RFC 6605
# section 4)
_ECDSA_KEY_LENGTHS = {13: 64, 14: 96}
# RRSIG times are 32 bit serial numbers (RFC 4034 section 3.1.5). An expiration
# that's further than this after the inception counts as before it, and at
# exactly this far neither is before the other (RFC 1982 section 3.2).
_SERIAL_HALF = 2**31

# Why validators don't use a key or a DS record.
#: Both, its algorithm isn't one of :data:`SUPPORTED_ALGORITHMS`.
UNSUPPORTED_ALGORITHM = 'unsupported-algorithm'
#: Both, its algorithm is one of :data:`FORBIDDEN_ALGORITHMS`.
FORBIDDEN_ALGORITHM = 'forbidden-algorithm'
#: A key without the zone key flag.
NOT_ZONE_KEY = 'not-zone-key'
#: A key with the revoke flag.
REVOKED = 'revoked'
#: A key with a protocol other than 3.
BAD_PROTOCOL = 'bad-protocol'
#: A key without a public key.
EMPTY_KEY = 'empty-key'
#: A DS record whose digest can't be computed here. Validators may support it.
UNKNOWN_DIGEST_TYPE = 'unknown-digest-type'
#: A DS record with a SHA-1 digest next to a usable one with a stronger one,
#: they're to ignore it (RFC 4509 section 3).
SUPERSEDED_DIGEST_TYPE = 'superseded-digest-type'

# What came of checking a signature, whether it's current is separate.
#: It checks out.
VALID = 'valid'
#: It doesn't.
INVALID = 'invalid'
#: The cryptography here can't check it, it never counts as valid.
UNVERIFIABLE = 'unverifiable'
#: It wasn't checked, or not with every key it may be by, for
#: :data:`MAX_SIGNATURES` or :data:`MAX_KEYS`. It never counts as valid.
NOT_CHECKED = 'not-checked'
#: No key that validators would use has its key tag and algorithm.
NO_KEY = 'no-key'

# How validators see the zone at a server, or as a whole.
#: It validates.
VALIDATES = 'validates'
#: It's bogus.
FAILS = 'fails'
#: There's no DS record that they would use, so they don't validate it.
INSECURE = 'insecure'
#: It can't be told. This is never to be taken for validating.
UNKNOWN = 'unknown'

# Why it isn't VALIDATES.
#: INSECURE, the parent has no DS records.
NO_DS = 'no-ds'
#: INSECURE, it has some and validators use none of them.
NO_USABLE_DS = 'no-usable-ds'
#: UNKNOWN, it isn't known whether the parent has DS records.
DS_UNKNOWN = 'ds-unknown'
#: UNKNOWN, at least one DS record is only out for its digest type and either
#: no other can be used, or this is about validators that only use the
#: strongest digest type. That may be the one that can't be computed here.
DS_DIGEST_TYPE = 'ds-digest-type'
#: UNKNOWN, the server didn't answer enough to tell.
NOT_ANSWERED = 'not-answered'
#: UNKNOWN, it takes a signature that can't be checked here.
SIGNATURE_UNVERIFIABLE = 'signature-unverifiable'
#: UNKNOWN, not all of the current signatures over its DNSKEY and SOA records
#: were checked, for :data:`MAX_SIGNATURES` or :data:`MAX_KEYS`. That's so even
#: when those that were are enough to validate it, a validator with such limits
#: may check others first and give up. Ones that aren't current don't matter,
#: validators discard those without checking them.
CHECK_LIMIT = 'check-limit'
#: FAILS, its SOA or DNSKEY records are missing or aren't signed at all.
UNSIGNED = 'unsigned'
#: FAILS, it serves no usable key that a DS record matches.
NO_MATCHING_KEY = 'no-matching-key'
#: FAILS, no key that a DS record matches has a valid and current signature
#: over the DNSKEY records.
DNSKEY_SIGNATURE = 'dnskey-signature'
#: FAILS, no usable key has a valid and current signature over the SOA record.
SOA_SIGNATURE = 'soa-signature'


@dataclass(frozen=True)
class Key:
    '''
    A DNSKEY record that a server serves.
    '''

    rdata: DNSKEY
    key_tag: int
    #: Why validators don't use it, e.g. :data:`REVOKED`, None when they do.
    problem: str | None = None

    @property
    def algorithm(self):
        return self.rdata.algorithm

    @property
    def flags(self):
        return self.rdata.flags


@dataclass(frozen=True)
class Signature:
    '''
    A signature over a server's DNSKEY or SOA records.
    '''

    key_tag: int
    algorithm: int
    #: When its validity period starts and ends, seconds since the epoch.
    inception: int
    expiration: int
    #: Whether that period includes the time it's judged at. Never when it's
    #: 2^31 seconds or longer, the expiration doesn't count as after the
    #: inception then (RFC 4034 section 3.1.5).
    current: bool
    #: The usable keys with its key tag and algorithm that it was checked with,
    #: there can be several, and :data:`VALID`, :data:`INVALID` or
    #: :data:`UNVERIFIABLE`. It's checked as of a time in its validity period,
    #: see :attr:`current`.
    results: tuple[tuple[Key, str], ...] = ()
    #: Whether there are more such keys that it wasn't checked with, for
    #: :data:`MAX_SIGNATURES` or :data:`MAX_KEYS`.
    limited: bool = False

    @property
    def result(self):
        '''
        :data:`VALID` when it is with one of the keys, else
        :data:`NOT_CHECKED` when it's :attr:`limited`, else
        :data:`UNVERIFIABLE` when it is with one of them, else
        :data:`INVALID`. :data:`NO_KEY` when there are no keys for it.
        '''
        results = {result for _, result in self.results}
        if self.limited:
            results.add(NOT_CHECKED)
        for result in (VALID, NOT_CHECKED, UNVERIFIABLE, INVALID):
            if result in results:
                return result
        return NO_KEY


@dataclass(frozen=True)
class DsMatch:
    '''
    A key that a DS record matches and the server that serves it.
    '''

    server: ServerObservation
    key: Key


@dataclass(frozen=True)
class DsFacts:
    '''
    One of the parent's DS records.
    '''

    rdata: DS
    #: Why validators don't use it, e.g. :data:`UNSUPPORTED_ALGORITHM`, None
    #: when they do.
    problem: str | None = None
    #: Whether validators that only use the strongest digest type use it.
    #: Those that use any do when there's no :attr:`problem`.
    strongest: bool = False
    #: The served keys it matches, usable or not. Empty as well when its
    #: digest can't be computed.
    matches: tuple[DsMatch, ...] = ()


@dataclass(frozen=True)
class Chain:
    '''
    How validators see a server: with the DS records they use, one has to
    match a usable key it serves, that key has to have a valid and current
    signature over its DNSKEY records, and any of its usable keys one over its
    SOA record, which stands for the rest of the zone.
    '''

    #: :data:`VALIDATES`, :data:`FAILS`, :data:`INSECURE` or :data:`UNKNOWN`.
    outcome: str
    #: Why it isn't :data:`VALIDATES`, e.g. :data:`NO_MATCHING_KEY`.
    reason: str | None = None


@dataclass(frozen=True)
class ServerFacts:
    '''
    What a server's answers amount to.
    '''

    observation: ServerObservation
    #: Whether both its SOA and its DNSKEY records have signatures, whatever
    #: those are worth. None when it didn't answer enough to tell.
    signed: bool | None
    keys: tuple[Key, ...] = ()
    #: Current ones first, as those over the SOA record.
    dnskey_signatures: tuple[Signature, ...] = ()
    soa_signatures: tuple[Signature, ...] = ()
    #: How validators that use DS records of any digest type see it.
    any_digest: Chain = Chain(UNKNOWN, NOT_ANSWERED)
    #: How those that only use the ones of the strongest digest type do.
    strongest_digest: Chain = Chain(UNKNOWN, NOT_ANSWERED)


@dataclass(frozen=True)
class ZoneFacts:
    '''
    How validators see a zone, see :func:`validate`.
    '''

    #: What it's all based on.
    observation: ZoneObservation
    #: The time the signatures were judged at, seconds since the epoch.
    now: int | float
    #: The parent's DS records, None when they aren't known.
    ds: tuple[DsFacts, ...] | None
    #: One for each server in the observation, in its order, those that didn't
    #: answer included.
    servers: tuple[ServerFacts, ...]
    #: The outcome for validators that use DS records of any digest type, the
    #: worst of the servers that aren't in :attr:`unchecked`:
    #: :data:`FAILS`, :data:`UNKNOWN`, then :data:`VALIDATES`.
    #: :data:`UNKNOWN` when there are none. :data:`INSECURE` is about the DS
    #: records alone and always the outcome everywhere. It says nothing about
    #: servers that weren't checked, see :attr:`complete`.
    any_digest: str
    #: The same for those that only use the ones of the strongest digest type.
    #: Never :data:`VALIDATES` when a DS record is only out for a digest type
    #: that can't be computed here, see :func:`validate`.
    strongest_digest: str

    @property
    def unchecked(self):
        '''
        The servers that didn't answer enough to tell whether they serve the
        zone signed.
        '''
        return tuple(s for s in self.servers if s.signed is None)

    @property
    def set_aside(self):
        '''
        The servers in
        :attr:`~octodns_dnssec_verify.observe.ZoneObservation.set_aside`, all
        of them are in :attr:`unchecked` too.
        '''
        aside = {id(server) for server in self.observation.set_aside}
        return tuple(s for s in self.servers if id(s.observation) in aside)

    @property
    def complete(self):
        '''
        Whether the outcomes cover every address of every nameserver. Not when
        some are in :attr:`unchecked` or couldn't be looked up, the zone's time
        ran out, or none are known. Nor when a server didn't answer with its NS
        records, whether the parent delegates to it or not: resolvers use the
        nameservers in those too, and there may be ones that weren't seen.

        Addresses that this host has no route to don't count when their
        nameserver answered at another one, see :attr:`set_aside`.
        '''
        aside = {id(server) for server in self.set_aside}
        return bool(
            self.servers
            and all(
                s.signed is not None and s.observation.ns is not None
                for s in self.servers
                if id(s) not in aside
            )
            and not self.observation.nameserver_errors
            and not self.observation.budget_exhausted
        )


def _algorithm_problem(algorithm):
    if algorithm in FORBIDDEN_ALGORITHMS:
        return FORBIDDEN_ALGORITHM
    if algorithm not in SUPPORTED_ALGORITHMS:
        return UNSUPPORTED_ALGORITHM
    return None


def _key(rdata):
    if not rdata.flags & dns.dnssec.Flag.ZONE:
        problem = NOT_ZONE_KEY
    elif rdata.flags & dns.dnssec.Flag.REVOKE:
        problem = REVOKED
    elif rdata.protocol != 3:
        problem = BAD_PROTOCOL
    elif not rdata.key:
        problem = EMPTY_KEY
    else:
        problem = _algorithm_problem(rdata.algorithm)
    return Key(rdata, dns.dnssec.key_id(rdata), problem)


def _check(rrset, rrsig, key):
    '''
    Check a signature with exactly one key, others can have its key tag and
    algorithm too, as of a time in its validity period.
    '''
    if rrsig.labels != len(rrset.name) - 1:
        # fewer is for records made from a wildcard and dnspython takes them
        # for that, a zone's own records can't be (RFC 4035 section 5.3.4)
        return INVALID
    key_length = _ECDSA_KEY_LENGTHS.get(key.algorithm)
    if key_length is not None and len(key.rdata.key) != key_length:
        # dnspython ignores what's after the key, validators don't
        return INVALID
    try:
        dns.dnssec.validate_rrsig(
            rrset, rrsig, {rrset.name: [key.rdata]}, now=rrsig.inception
        )
    except (dns.dnssec.UnsupportedAlgorithm, CryptographyUnsupportedAlgorithm):
        return UNVERIFIABLE
    except (dns.dnssec.ValidationFailure, StructError):
        # dnspython before 2.9 gives the latter for an RSA key that's cut off in
        # the length of its exponent
        return INVALID
    return VALID


def _usable_by_tag(keys):
    # the usable keys by what a signature says about the key that made it
    ret = defaultdict(set)
    for key in keys:
        if key.problem is None:
            ret[(key.key_tag, key.algorithm)].add(key)
    return ret


def _current(rrsig, now):
    return (
        rrsig.inception
        <= now
        <= rrsig.expiration
        < rrsig.inception + _SERIAL_HALF
    )


def _signatures(answer, keys, now):
    if answer is None or not answer.rrset:
        return ()
    by_tag = _usable_by_tag(keys)
    ret = []
    checked = 0
    # ones that are left over, expired, mustn't use up the limit
    for current, rrsig in sorted(
        ((_current(r, now), r) for r in answer.rrsig or ()),
        key=lambda pair: not pair[0],
    ):
        candidates = by_tag[(rrsig.key_tag, rrsig.algorithm)]
        tried = []
        if candidates and checked < MAX_SIGNATURES:
            checked += 1
            tried = sorted(candidates, key=lambda key: key.rdata)[:MAX_KEYS]
        ret.append(
            Signature(
                key_tag=rrsig.key_tag,
                algorithm=rrsig.algorithm,
                inception=rrsig.inception,
                expiration=rrsig.expiration,
                current=current,
                results=tuple(
                    (key, _check(answer.rrset, rrsig, key)) for key in tried
                ),
                limited=len(tried) < len(candidates),
            )
        )
    return tuple(ret)


def soa_signatures(server, keys, now):
    '''
    Check the signatures over a server's SOA record with other keys than the
    ones it serves, the way that :func:`validate` does with those and within
    the same limits. Resolvers keep a zone's DNSKEY records and use them for
    whatever its other servers answer.

    :param server: The server.
    :type server: ServerFacts
    :param keys: The keys, e.g. the ones that another server serves.
    :type keys: collection of Key
    :param now: The time to judge the signatures at, seconds since the epoch.
    :type now: int or float

    :return: What :attr:`ServerFacts.soa_signatures` would be with them.
    :rtype: tuple[Signature, ...]
    '''
    return _signatures(server.observation.soa, keys, now)


def with_ds_for(facts, key):
    '''
    A zone as it would be with a DS record for a key as its only one, with the
    signatures as they've been checked before.

    :param facts: The zone.
    :type facts: ZoneFacts
    :param key: The key.
    :type key: Key

    :return: The facts with that DS record, a SHA-256 one. How validators see
             the zone with it isn't worked out, the outcomes are still those
             without it.
    :rtype: ZoneFacts
    '''
    name = dns.name.from_text(facts.observation.zone_name)
    text = dns.dnssec.make_ds(name, key.rdata, 'SHA256').to_text()
    return replace(facts, ds=_ds(name, [text], facts.servers))


def _signed(server):
    # one without signatures is enough to tell that it's unsigned, even when
    # the other query wasn't answered
    answers = (server.soa, server.dnskey)
    if any(a is not None and not (a.rrset and a.rrsig) for a in answers):
        return False
    return None if None in answers else True


def _server(server, now):
    keys = tuple(
        _key(rdata) for rdata in (server.dnskey and server.dnskey.rrset) or ()
    )
    return ServerFacts(
        observation=server,
        signed=_signed(server),
        keys=keys,
        dnskey_signatures=_signatures(server.dnskey, keys, now),
        soa_signatures=_signatures(server.soa, keys, now),
    )


def ds_matches(name, rdata, key):
    '''
    :param name: The zone's name.
    :type name: dns.name.Name
    :param rdata: A DS record.
    :type rdata: dns.rdtypes.ANY.DS.DS
    :param key: A key it serves.
    :type key: Key

    :return: Whether the DS record is for that key, never when its digest type
             can't be computed here.
    :rtype: bool
    '''
    if (rdata.key_tag, rdata.algorithm) != (key.key_tag, key.algorithm):
        return False
    digest = _DIGESTS.get(rdata.digest_type)
    if digest is None:
        return False
    # RFC 4034 section 5.1.4
    wire = name.canonicalize().to_wire() + key.rdata.to_wire()
    return digest(wire).digest() == rdata.digest


def _ds(name, parent_ds, servers):
    rdatas = [
        dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.DS, text)
        for text in parent_ds
    ]
    problems = []
    for rdata in rdatas:
        problem = _algorithm_problem(rdata.algorithm)
        if problem is None and rdata.digest_type not in _DIGESTS:
            problem = UNKNOWN_DIGEST_TYPE
        problems.append(problem)
    # only those for keys that validators support count
    strongest = max(
        (r.digest_type for r, p in zip(rdatas, problems) if p is None),
        default=None,
    )
    ret = []
    for rdata, problem in zip(rdatas, problems):
        if (
            problem is None
            and rdata.digest_type == _SHA1_DIGEST
            and strongest != _SHA1_DIGEST
        ):
            problem = SUPERSEDED_DIGEST_TYPE
        ret.append(
            DsFacts(
                rdata=rdata,
                problem=problem,
                strongest=problem is None and rdata.digest_type == strongest,
                matches=tuple(
                    DsMatch(server.observation, key)
                    for server in servers
                    for key in server.keys
                    if ds_matches(name, rdata, key)
                ),
            )
        )
    return tuple(ret)


def _ds_chain(ds):
    # what the DS records alone settle, None when it's up to the servers
    if ds is None:
        return Chain(UNKNOWN, DS_UNKNOWN)
    if not ds:
        return Chain(INSECURE, NO_DS)
    problems = {d.problem for d in ds}
    if None in problems:
        return None
    if UNKNOWN_DIGEST_TYPE in problems:
        return Chain(UNKNOWN, DS_DIGEST_TYPE)
    return Chain(INSECURE, NO_USABLE_DS)


def signed_by(signatures, keys):
    '''
    Whether any of some keys signs a set of records. It takes one signature
    that's both valid and current, an expired valid one and a current one that
    can't be checked don't add up to that.

    :param signatures: The signatures over the records, e.g.
                       :attr:`ServerFacts.soa_signatures`.
    :type signatures: iterable of Signature
    :param keys: The keys that count.
    :type keys: collection of Key

    :return: :data:`VALID` when one does, else :data:`NOT_CHECKED` or
             :data:`UNVERIFIABLE` when that depends on a signature that wasn't
             or can't be checked, else :data:`INVALID`.
    :rtype: str
    '''
    by_tag = _usable_by_tag(keys)
    results = set()
    for signature in signatures:
        if not signature.current:
            continue
        candidates = by_tag[(signature.key_tag, signature.algorithm)]
        found = [r for key, r in signature.results if key in candidates]
        results.update(found)
        if signature.limited and len(found) < len(candidates):
            results.add(NOT_CHECKED)
    for result in (VALID, NOT_CHECKED, UNVERIFIABLE):
        if result in results:
            return result
    return INVALID


def _server_chain(server, ds, unknown_digest_type=False):
    # ds are the DS records that the validators use, unknown_digest_type is
    # whether they may use one that can't be computed instead
    if server.signed is None:
        return Chain(UNKNOWN, NOT_ANSWERED)
    if not server.signed:
        return Chain(FAILS, UNSIGNED)
    matched = [
        match.key
        for d in ds
        for match in d.matches
        if match.server is server.observation and match.key.problem is None
    ]
    if not matched:
        return Chain(FAILS, NO_MATCHING_KEY)
    # exactly the keys the DS records match, one that shares its key tag and
    # algorithm with one of them won't do
    dnskey = signed_by(server.dnskey_signatures, matched)
    if dnskey == INVALID:
        return Chain(FAILS, DNSKEY_SIGNATURE)
    soa = signed_by(server.soa_signatures, server.keys)
    if soa == INVALID:
        return Chain(FAILS, SOA_SIGNATURE)
    # whatever wasn't checked can't undo the failures above
    if any(
        s.current and s.limited
        for s in server.dnskey_signatures + server.soa_signatures
    ):
        return Chain(UNKNOWN, CHECK_LIMIT)
    if UNVERIFIABLE in (dnskey, soa):
        return Chain(UNKNOWN, SIGNATURE_UNVERIFIABLE)
    if unknown_digest_type:
        return Chain(UNKNOWN, DS_DIGEST_TYPE)
    return Chain(VALIDATES)


def _worst(chains):
    outcomes = {chain.outcome for chain in chains}
    for outcome in (FAILS, UNKNOWN, VALIDATES):
        if outcome in outcomes:
            return outcome
    return UNKNOWN


def validate(observation, parent_ds, now):
    '''
    Work out how validating resolvers see a zone. This only looks at what it's
    given, it makes no queries. The same observation can be looked at with
    other DS records, e.g. ones that aren't at the parent yet.

    When some DS records can be used and others are only out for a digest type
    that can't be computed here, validators that support that type may take it
    for the strongest one, and whether the zone validates with it isn't known.
    ``strongest_digest`` is :data:`UNKNOWN` then where it would be
    :data:`VALIDATES`, for :data:`DS_DIGEST_TYPE`. That's only for
    ``strongest_digest``, ``any_digest`` goes by the ones that can be used.

    :param observation: What was seen of the zone, see
                        :func:`~octodns_dnssec_verify.observe.observe`.
    :type observation: ZoneObservation
    :param parent_ds: The RDATA text of the zone's DS records at its parent,
                      as :func:`octodns.dnssec.parent_ds` returns them. None
                      when they couldn't be looked up, that's not the same as
                      empty, which is that there are none.
    :type parent_ds: iterable of str or None
    :param now: The time to judge the signatures at, seconds since the epoch.
    :type now: int or float

    :rtype: ZoneFacts

    :raises dns.exception.DNSException: When a DS record isn't valid RDATA
                                        text.
    '''
    servers = [_server(server, now) for server in observation.servers]
    ds = None
    if parent_ds is not None:
        name = dns.name.from_text(observation.zone_name)
        ds = _ds(name, parent_ds, servers)
    chain = _ds_chain(ds)
    if chain is not None:
        servers = [
            replace(server, any_digest=chain, strongest_digest=chain)
            for server in servers
        ]
        any_digest = strongest_digest = chain.outcome
    else:
        usable = [d for d in ds if d.problem is None]
        strongest = [d for d in usable if d.strongest]
        unknown_digest_type = any(d.problem == UNKNOWN_DIGEST_TYPE for d in ds)
        servers = [
            replace(
                server,
                any_digest=_server_chain(server, usable),
                strongest_digest=_server_chain(
                    server, strongest, unknown_digest_type
                ),
            )
            for server in servers
        ]
        checked = [server for server in servers if server.signed is not None]
        any_digest = _worst(server.any_digest for server in checked)
        strongest_digest = _worst(server.strongest_digest for server in checked)
    return ZoneFacts(
        observation=observation,
        now=now,
        ds=ds,
        servers=tuple(servers),
        any_digest=any_digest,
        strongest_digest=strongest_digest,
    )
