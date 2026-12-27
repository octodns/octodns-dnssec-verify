#
# Checks what was observed of a zone, without any text for users
#

from dataclasses import dataclass, replace

import dns.name
import dns.rdatatype

from .observe import LAME, NO_ANSWER, OK, ServerObservation
from .validate import (
    BAD_PROTOCOL,
    EMPTY_KEY,
    FAILS,
    FORBIDDEN_ALGORITHM,
    FORBIDDEN_ALGORITHMS,
    INSECURE,
    INVALID,
    NO_KEY,
    NO_MATCHING_KEY,
    NOT_CHECKED,
    SUPPORTED_ALGORITHMS,
    UNKNOWN,
    UNKNOWN_DIGEST_TYPE,
    UNSUPPORTED_ALGORITHM,
    UNVERIFIABLE,
    VALID,
    VALIDATES,
    DsFacts,
    DsMatch,
    Key,
    ServerFacts,
    Signature,
    ds_matches,
    signed_by,
)

#: A signature that expires sooner than this, in seconds, is a warning when
#: it's also in the last quarter of its validity period. Signers that sign
#: answers as they're asked for use validity periods of a couple of days,
#: theirs are always about halfway through.
SIGNATURE_EXPIRY_WARNING = 3 * 24 * 60 * 60

# The statuses a finding can have.
#: Validators fail the zone, all of them or some, e.g. those that only use DS
#: records of the strongest digest type, going by what its nameservers and its
#: parent answered.
PROBLEM = 'problem'
WARNING = 'warning'
#: It couldn't be checked.
SKIPPED = 'skipped'
INFO = 'info'
PASSED = 'ok'
#: All of them, most severe first.
STATUSES = (PROBLEM, WARNING, SKIPPED, INFO, PASSED)

# What a check found, its code. Which check has which is in its docstring.
ADDRESSES_UNCHECKED = 'addresses-unchecked'
ALL_ANSWERED = 'all-answered'
ALL_SIGNED = 'all-signed'
ALL_WORK = 'all-work'
CANT_TELL = 'cant-tell'
CURRENT = 'current'
DIFFERENT = 'different'
DS_WITHOUT_DELEGATION = 'ds-without-delegation'
EXPIRES_SOON = 'expires-soon'
FAILS_STRONGEST = 'fails-strongest'
FAMILY_UNREACHABLE = 'family-unreachable'
FOUND = 'found'
LEFTOVER = 'leftover'
LOOKUP_FAILED = 'lookup-failed'
MATCHES = 'matches'
MISMATCH = 'mismatch'
NO_APEX_NS = 'no-apex-ns'
NONE = 'none'
NONE_ANSWERED = 'none-answered'
NONE_SIGNED = 'none-signed'
NONE_USABLE = 'none-usable'
NONE_WORK = 'none-work'
NOT_CURRENT = 'not-current'
NOT_DELEGATED = 'not-delegated'
SAME = 'same'
SHARED = 'shared'
SOME_CURRENT = 'some-current'
SOME_DONT_WORK = 'some-dont-work'
SOME_FAILED = 'some-failed'
SOME_SIGNED = 'some-signed'
SOME_UNDECIDED = 'some-undecided'
SOME_UNCHECKED = 'some-unchecked'
SUITABLE = 'suitable'
UNSUITABLE = 'unsuitable'
UNUSABLE_KEYS = 'unusable-keys'
ZONE_SIGNED = 'zone-signed'

# Why something's in a finding's details, next to the reasons, problems and
# results in validate and the statuses in observe.
#: A DS record leads to a key that signs the DNSKEY records, on some server and
#: on every one that answered with its keys, or that it has none, where no DS
#: record of the strongest digest type does.
WORKS = 'works'
#: The same, but the key doesn't have the SEP flag. The DS record is likely for
#: a zone signing key.
NO_SEP = 'no-sep'
#: A DS record works on some server and isn't known to on another, which may
#: have no keys at all, where none of the strongest digest type is either.
WORKS_ON_SOME = 'works-on-some'
#: A DS record has the key tag and algorithm of a served key, but its digest
#: is of something else.
DIGEST_MISMATCH = 'digest-mismatch'
#: A DS record has the digest of a served key, but not its key tag or algorithm.
KEY_MISMATCH = 'key-mismatch'
#: A DS record only matches served keys that validators don't use.
KEY_UNUSABLE = 'key-unusable'
#: A DS record matches a served key and there's no signature by it over the
#: DNSKEY records.
KEY_DOESNT_SIGN = 'key-doesnt-sign'
#: There's a current one, it doesn't check out.
SIGNATURE_INVALID = 'signature-invalid'
#: There's only one that isn't in its validity period.
SIGNATURE_NOT_CURRENT = 'signature-not-current'
#: A DS record's digest is SHA-1, they mustn't be made any more (RFC 8624).
SHA1_DIGEST = 'sha1-digest'
#: A nameserver may have addresses that weren't asked, for a failed lookup, the
#: number of nameservers or having none, see
#: :attr:`~octodns_dnssec_verify.observe.ZoneObservation.nameserver_errors`.
NAMESERVER_ERROR = 'nameserver-error'
#: A nameserver is in the parent's delegation and no server's NS records.
ONLY_AT_PARENT = 'only-at-parent'
#: A nameserver is in the zone's own NS records and not in the delegation.
ONLY_IN_ZONE = 'only-in-zone'
#: A nameserver is in both, but not in every server's NS records.
NOT_ON_ALL = 'not-on-all'
NO_SOA = 'no-soa'
SOA_UNSIGNED = 'soa-unsigned'
NO_DNSKEY = 'no-dnskey'
DNSKEY_UNSIGNED = 'dnskey-unsigned'
EXPIRED = 'expired'
NOT_YET_VALID = 'not-yet-valid'
#: A signature's validity period is 2^31 seconds or longer, it's never current,
#: see :attr:`~octodns_dnssec_verify.validate.Signature.current`.
PERIOD_TOO_LONG = 'period-too-long'


# What a DS record can be on a server, best first
_DS_REASONS = (
    WORKS,
    NO_SEP,
    NOT_CHECKED,
    UNVERIFIABLE,
    SIGNATURE_NOT_CURRENT,
    SIGNATURE_INVALID,
    KEY_DOESNT_SIGN,
    KEY_UNUSABLE,
    DIGEST_MISMATCH,
    KEY_MISMATCH,
    NO_MATCHING_KEY,
    NO_DNSKEY,
)
# The reasons that leave open whether a DS record works
_UNDECIDED = {NOT_CHECKED, UNVERIFIABLE, UNKNOWN_DIGEST_TYPE}

_WORKS = {WORKS, NO_SEP}

_SEP_FLAG = 1


@dataclass(frozen=True)
class ServerDetail:
    '''
    A server the zone's nameservers have at one of their addresses.
    '''

    server: ServerFacts
    reason: str | None = None


@dataclass(frozen=True)
class DsServerDetail:
    '''
    What one of the parent's DS records is on a server.
    '''

    server: ServerFacts
    reason: str
    #: The server's keys that the reason is about, see
    #: :attr:`DsDetail.matches`.
    keys: tuple[Key, ...] = ()


@dataclass(frozen=True)
class DsDetail:
    '''
    One of the parent's DS records.
    '''

    ds: DsFacts
    reason: str
    #: The served keys that the reason is about and where they're served: when
    #: it works those that sign, for :data:`DIGEST_MISMATCH` those with its key
    #: tag, for :data:`KEY_MISMATCH` those with its digest, for others those
    #: that it matches.
    matches: tuple[DsMatch, ...] = ()
    #: In ``parent-ds-keys``, the servers that this DS record isn't known to
    #: work on and none of the strongest digest type is either, with what this
    #: one is there. Validators may use just those.
    failing: tuple[ServerDetail, ...] = ()
    #: In ``parent-ds-keys``, what it is on each server that answered with its
    #: keys, or that it has none, whatever other DS records are there. Empty
    #: when validators don't use it.
    servers: tuple[DsServerDetail, ...] = ()


@dataclass(frozen=True)
class NameserverDetail:
    '''
    A nameserver, by its name.
    '''

    name: dns.name.Name
    reason: str
    #: What came of asking it at the address this is about, None when it's
    #: about the nameserver as a whole.
    server: ServerObservation | None = None
    #: The servers whose NS records it's in, in ``delegation``.
    listed_by: tuple[ServerObservation, ...] = ()


@dataclass(frozen=True)
class KeyDetail:
    '''
    A key that a server serves, the reason is the key's problem.
    '''

    server: ServerFacts
    key: Key
    reason: str


@dataclass(frozen=True)
class SignatureDetail:
    '''
    A signature that a server serves.
    '''

    server: ServerFacts
    #: The type of the records it's over, SOA or DNSKEY.
    rdtype: dns.rdatatype.RdataType
    signature: Signature
    reason: str


@dataclass(frozen=True)
class Finding:
    '''
    What one check found. The checks see the zone as validators do on the
    servers that answered, others may serve something else, see
    :attr:`~octodns_dnssec_verify.validate.ZoneFacts.complete`.
    '''

    #: The check's id.
    check: str
    #: One of :data:`STATUSES`.
    status: str
    #: What it found.
    code: str
    #: What that's based on.
    details: tuple[
        DsDetail
        | ServerDetail
        | NameserverDetail
        | KeyDetail
        | SignatureDetail,
        ...,
    ] = ()


def _usable(facts):
    # the parent's DS records that validators use
    return [ds for ds in facts.ds or () if ds.problem is None]


def _severity(facts):
    # validators only fail the zone when they use a DS
    return PROBLEM if _usable(facts) else WARNING


def _checked(facts):
    return [server for server in facts.servers if server.signed is not None]


def _signed(facts):
    return [server for server in facts.servers if server.signed]


def matched_keys(server, ds):
    '''
    :param server: What a server serves.
    :type server: ServerFacts
    :param ds: DS records.
    :type ds: iterable of DsFacts

    :return: The usable keys it serves that any of the DS records match.
    :rtype: list[Key]
    '''
    return [
        match.key
        for d in ds
        for match in d.matches
        if match.server is server.observation and match.key.problem is None
    ]


def check_parent_ds(facts):
    '''
    ``parent-ds``, whether the parent has DS records: :data:`LOOKUP_FAILED`,
    :data:`FOUND`, :data:`ZONE_SIGNED` when it has none and some server serves
    the zone signed, or :data:`NONE`.
    '''
    if facts.ds is None:
        return Finding('parent-ds', SKIPPED, LOOKUP_FAILED)
    if facts.ds:
        return Finding('parent-ds', PASSED, FOUND)
    if _signed(facts):
        return Finding('parent-ds', INFO, ZONE_SIGNED)
    return Finding('parent-ds', PASSED, NONE)


def check_parent_ds_digest(facts):
    '''
    ``parent-ds-digest``, whether the parent's DS records use SHA-256 or
    SHA-384: :data:`SUITABLE` or :data:`UNSUITABLE`, with those that don't,
    :data:`SHA1_DIGEST` or
    :data:`~octodns_dnssec_verify.validate.UNKNOWN_DIGEST_TYPE`.
    '''
    if not facts.ds:
        return None
    details = tuple(
        DsDetail(
            ds,
            SHA1_DIGEST if ds.rdata.digest_type == 1 else UNKNOWN_DIGEST_TYPE,
            ds.matches,
        )
        for ds in facts.ds
        if ds.rdata.digest_type not in (2, 4)
    )
    if details:
        return Finding('parent-ds-digest', WARNING, UNSUITABLE, details)
    return Finding('parent-ds-digest', PASSED, SUITABLE)


def _ds_on(name, ds, server):
    # what a DS record that validators use is on a server, and the server's
    # keys that's about
    if not server.keys:
        return NO_DNSKEY, []
    matched = [m.key for m in ds.matches if m.server is server.observation]
    usable = [key for key in matched if key.problem is None]
    if usable:
        result = signed_by(server.dnskey_signatures, usable)
        if result == VALID:
            signing = [
                key
                for key in usable
                if signed_by(server.dnskey_signatures, [key]) == VALID
            ]
            has_sep = any(key.flags & _SEP_FLAG for key in signing)
            return WORKS if has_sep else NO_SEP, signing
        if result != INVALID:
            return result, usable
        by_key = [
            s
            for s in server.dnskey_signatures
            if (s.key_tag, s.algorithm)
            == (ds.rdata.key_tag, ds.rdata.algorithm)
        ]
        if not by_key:
            return KEY_DOESNT_SIGN, usable
        if any(s.current for s in by_key):
            return SIGNATURE_INVALID, usable
        return SIGNATURE_NOT_CURRENT, usable
    if matched:
        return KEY_UNUSABLE, matched
    rdata = ds.rdata
    keys = [
        key
        for key in server.keys
        if (key.key_tag, key.algorithm) == (rdata.key_tag, rdata.algorithm)
    ]
    if keys:
        return DIGEST_MISMATCH, keys
    keys = [
        key
        for key in server.keys
        if ds_matches(
            name,
            rdata.replace(key_tag=key.key_tag, algorithm=key.algorithm),
            key,
        )
    ]
    if keys:
        return KEY_MISMATCH, keys
    return NO_MATCHING_KEY, []


def _ds_detail(ds, found, unserved):
    # found has what it is on each server, unserved the servers that no DS
    # record of the strongest digest type is known to work on
    if ds.problem is not None:
        return DsDetail(ds, ds.problem, ds.matches)
    by_reason = {}
    for server, reason, keys in found:
        by_reason.setdefault(reason, []).extend(
            DsMatch(server.observation, key) for key in keys
        )
    failing = tuple(
        ServerDetail(server, reason)
        for server, reason, _ in found
        if server in unserved and reason not in _WORKS
    )
    servers = tuple(DsServerDetail(s, r, tuple(keys)) for s, r, keys in found)
    works = by_reason.get(WORKS, []) + by_reason.get(NO_SEP, [])
    if works and failing:
        return DsDetail(ds, WORKS_ON_SOME, tuple(works), failing, servers)
    reason = next(r for r in _DS_REASONS if r in by_reason)
    return DsDetail(ds, reason, tuple(by_reason[reason]), failing, servers)


def check_parent_ds_keys(facts):
    '''
    ``parent-ds-keys``, what each of the parent's DS records leads to among
    the keys that are served:

    - :data:`ALL_WORK`
    - :data:`SOME_UNDECIDED`, some do and it isn't known whether the others do,
      or whether they do everywhere
    - :data:`NO_SEP`, none is known not to, some do for a key without the SEP
      flag, whether or not they're known to everywhere
    - :data:`SOME_DONT_WORK`, a problem when that leaves a server without any
      of the strongest digest type that does or may, some validators only use
      those. Also when none of the others is known to work.
    - :data:`NONE_WORK`
    - :data:`NONE_USABLE` when validators use none of them
    - :data:`CANT_TELL` when none is known to work and there's no server that
      those of the strongest digest type are all known not to work on, or no
      server answered whether it has keys

    The details have each DS and the reason, its problem when validators don't
    use it, else the best of what it is on each server that answered with its
    keys, or that it has none:
    :data:`WORKS`, :data:`NO_SEP`,
    :data:`~octodns_dnssec_verify.validate.NOT_CHECKED` or
    :data:`~octodns_dnssec_verify.validate.UNVERIFIABLE` when it can't be told
    whether the key signs, :data:`SIGNATURE_NOT_CURRENT`,
    :data:`SIGNATURE_INVALID`, :data:`KEY_DOESNT_SIGN`, :data:`KEY_UNUSABLE`,
    :data:`DIGEST_MISMATCH`, :data:`KEY_MISMATCH`,
    :data:`~octodns_dnssec_verify.validate.NO_MATCHING_KEY` or
    :data:`NO_DNSKEY`. It's
    :data:`WORKS_ON_SOME` when it works on some and there are others in
    :attr:`DsDetail.failing`, which has what it is on each of those.
    :attr:`DsDetail.servers` has that for all of them.
    '''
    if not facts.ds or not facts.servers:
        return None
    # without that there's no telling what they match
    if not any(s.observation.dnskey is not None for s in _checked(facts)):
        return Finding('parent-ds-keys', SKIPPED, CANT_TELL)
    name = dns.name.from_text(facts.observation.zone_name)
    usable = _usable(facts)
    servers = [s for s in facts.servers if s.observation.dnskey is not None]
    # by DS, then by server
    found = [
        [(server, *_ds_on(name, ds, server)) for server in servers]
        for ds in usable
    ]
    unserved = []
    fails = False
    for server, *per_ds in zip(servers, *found):
        reasons = {
            reason for ds, (_, reason, _) in zip(usable, per_ds) if ds.strongest
        }
        if not reasons & _WORKS:
            unserved.append(server)
            # those that only use these fail it, unless it didn't answer enough
            # to tell
            fails |= server.signed is not None and not reasons & _UNDECIDED
    by_ds = iter(found)
    details = tuple(
        _ds_detail(ds, next(by_ds) if ds.problem is None else (), unserved)
        for ds in facts.ds
    )
    reasons = {detail.reason for detail in details}
    failing = {f.reason for detail in details for f in detail.failing}
    if not reasons & {WORKS, NO_SEP, WORKS_ON_SOME}:
        if facts.any_digest == INSECURE:
            status, code = WARNING, NONE_USABLE
        elif not usable or not fails:
            status, code = SKIPPED, CANT_TELL
        elif reasons & _UNDECIDED:
            status, code = PROBLEM, SOME_DONT_WORK
        else:
            status, code = PROBLEM, NONE_WORK
    elif (reasons - {WORKS, NO_SEP, WORKS_ON_SOME} | failing) - _UNDECIDED:
        status, code = PROBLEM if fails else WARNING, SOME_DONT_WORK
    elif any(reason == NO_SEP for per_ds in found for _, reason, _ in per_ds):
        # that's known whatever isn't
        status, code = WARNING, NO_SEP
    elif reasons != {WORKS}:
        status, code = SKIPPED, SOME_UNDECIDED
    else:
        status, code = PASSED, ALL_WORK
    return Finding('parent-ds-keys', status, code, details)


def check_delegation(facts):
    '''
    ``delegation``, whether the parent's delegation and the zone's own NS
    records have the same nameservers: :data:`NOT_DELEGATED`,
    :data:`DS_WITHOUT_DELEGATION`, :data:`LOOKUP_FAILED`, :data:`SHARED` when
    the parent's servers serve the zone too so the delegation can't be seen,
    :data:`NO_APEX_NS` when no server answered with NS records,
    :data:`MATCHES`, or :data:`MISMATCH` with the nameservers that aren't in
    all of them, :data:`ONLY_AT_PARENT`, :data:`ONLY_IN_ZONE` or
    :data:`NOT_ON_ALL`.
    '''
    observation = facts.observation
    if observation.not_delegated is not None:
        if facts.ds:
            return Finding('delegation', WARNING, DS_WITHOUT_DELEGATION)
        return Finding('delegation', INFO, NOT_DELEGATED)
    if observation.delegation is None:
        return Finding('delegation', SKIPPED, LOOKUP_FAILED)
    if observation.shared:
        return Finding('delegation', INFO, SHARED)
    apex = [
        # an answer that there are none is one that lists none
        (server, {rdata.target for rdata in server.ns.rrset or ()})
        for server in observation.servers
        if server.ns is not None
    ]
    if not any(names for _, names in apex):
        return Finding('delegation', SKIPPED, NO_APEX_NS)
    parent = set(observation.delegation.nameservers)
    details = []
    for name in sorted(parent.union(*(names for _, names in apex))):
        listed_by = tuple(server for server, names in apex if name in names)
        if name not in parent:
            reason = ONLY_IN_ZONE
        elif not listed_by:
            reason = ONLY_AT_PARENT
        elif len(listed_by) < len(apex):
            reason = NOT_ON_ALL
        else:
            continue
        details.append(NameserverDetail(name, reason, listed_by=listed_by))
    if details:
        return Finding('delegation', WARNING, MISMATCH, tuple(details))
    return Finding('delegation', PASSED, MATCHES)


def check_nameservers_answer(facts):
    '''
    ``nameservers-answer``, whether every nameserver answered for the zone at
    every address: :data:`ALL_ANSWERED`, :data:`NONE_ANSWERED`,
    :data:`SOME_FAILED`, :data:`SOME_UNCHECKED` when none failed but a
    nameserver wasn't fully checked at any address,
    :data:`ADDRESSES_UNCHECKED` when each one was at another address,
    :data:`FAMILY_UNREACHABLE` when that's only for this host having no route to
    the IPv6 ones, or the IPv4 ones, see
    :attr:`~octodns_dnssec_verify.observe.ZoneObservation.unreachable_family`,
    or :data:`NOT_DELEGATED`. The details have the addresses that didn't, with
    their status, and the nameservers that may have others,
    :data:`NAMESERVER_ERROR`.
    '''
    observation = facts.observation
    if observation.not_delegated is not None:
        return Finding('nameservers-answer', SKIPPED, NOT_DELEGATED)
    if observation.delegation is None:
        return None
    details = tuple(
        NameserverDetail(server.name, server.status, server)
        for server in observation.servers
        if server.status != OK
    ) + tuple(
        NameserverDetail(name, NAMESERVER_ERROR)
        for name in observation.nameserver_errors
    )
    # whether any answered anything, and the ones that answered everything at
    # some address
    replied = any(
        answer is not None
        for server in observation.servers
        for answer in (server.soa, server.dnskey, server.ns)
    )
    answered = {s.name for s in observation.servers if s.status == OK}
    reasons = {detail.reason for detail in details}
    if not replied:
        status, code = SKIPPED, NONE_ANSWERED
    elif reasons & {NO_ANSWER, LAME, NAMESERVER_ERROR}:
        status, code = WARNING, SOME_FAILED
    elif {detail.name for detail in details} - answered:
        status, code = WARNING, SOME_UNCHECKED
    elif len(details) > len(observation.set_aside):
        status, code = INFO, ADDRESSES_UNCHECKED
    elif details:
        status, code = INFO, FAMILY_UNREACHABLE
    else:
        status, code = PASSED, ALL_ANSWERED
    return Finding('nameservers-answer', status, code, details)


def _unsigned_reason(server):
    soa = server.observation.soa
    dnskey = server.observation.dnskey
    if dnskey is not None and not dnskey.rrset:
        return NO_DNSKEY
    if dnskey is not None and not dnskey.rrsig:
        return DNSKEY_UNSIGNED
    return SOA_UNSIGNED if soa.rrset else NO_SOA


def check_nameservers_signed(facts):
    '''
    ``nameservers-signed``, whether the servers that answered serve the zone
    signed: :data:`ALL_SIGNED`, :data:`SOME_SIGNED`, :data:`NONE_SIGNED` or
    :data:`NOT_DELEGATED`. The details have the ones that don't and what's
    missing, :data:`NO_DNSKEY`, :data:`DNSKEY_UNSIGNED`, :data:`NO_SOA` or
    :data:`SOA_UNSIGNED`.
    '''
    if facts.observation.not_delegated is not None:
        return Finding('nameservers-signed', SKIPPED, NOT_DELEGATED)
    checked = _checked(facts)
    if not checked:
        return None
    details = tuple(
        ServerDetail(server, _unsigned_reason(server))
        for server in checked
        if not server.signed
    )
    if not details:
        return Finding('nameservers-signed', PASSED, ALL_SIGNED)
    if len(details) < len(checked):
        return Finding(
            'nameservers-signed', _severity(facts), SOME_SIGNED, details
        )
    # that's as it should be without DS records
    status = _severity(facts) if facts.ds else INFO
    return Finding('nameservers-signed', status, NONE_SIGNED, details)


def check_dnskey_consistent(facts):
    '''
    ``dnskey-consistent``, whether the servers that serve the zone signed
    serve the same keys: :data:`SAME` or :data:`DIFFERENT`, with each of them.
    None when there's nothing to compare.
    '''
    signed = _signed(facts)
    if len(signed) < 2:
        return None
    if len({frozenset(server.keys) for server in signed}) == 1:
        return Finding('dnskey-consistent', PASSED, SAME)
    return Finding(
        'dnskey-consistent',
        WARNING,
        DIFFERENT,
        tuple(ServerDetail(server) for server in signed),
    )


def check_dnskey_unusable(facts):
    '''
    ``dnskey-unusable``, :data:`UNUSABLE_KEYS` when there are malformed keys
    and None when there aren't. Ones that validators don't use on purpose,
    e.g. revoked ones, aren't.
    '''
    details = tuple(
        KeyDetail(server, key, key.problem)
        for server in facts.servers
        for key in server.keys
        if key.problem in (BAD_PROTOCOL, EMPTY_KEY)
    )
    if not details:
        return None
    return Finding('dnskey-unusable', WARNING, UNUSABLE_KEYS, details)


def check_chain(facts):
    '''
    ``chain``, whether validators can follow the chain of trust from the
    parent's DS records to the zone's records:
    :data:`~octodns_dnssec_verify.validate.VALIDATES`,
    :data:`~octodns_dnssec_verify.validate.FAILS`,
    :data:`FAILS_STRONGEST` when only validators that use the strongest digest
    type are known to fail it, a problem as well as there are such ones,
    :data:`NONE_USABLE` when they use none of the DS records, with those,
    :data:`CANT_TELL`, also when only validators that use any digest type are
    known to validate it, or :data:`NOT_DELEGATED`. The details have the
    servers that aren't known to validate for both kinds, whatever the code is
    those that didn't answer too but for the ones in
    :attr:`~octodns_dnssec_verify.validate.ZoneFacts.set_aside`, and why, see
    :attr:`~octodns_dnssec_verify.validate.ServerFacts.any_digest` and
    ``strongest_digest``, it's the reason of the worst of the two.
    '''
    if not facts.ds:
        return None
    if facts.observation.not_delegated is not None:
        return Finding('chain', SKIPPED, NOT_DELEGATED)
    if facts.any_digest == INSECURE:
        return Finding(
            'chain',
            WARNING,
            NONE_USABLE,
            tuple(DsDetail(ds, ds.problem, ds.matches) for ds in facts.ds),
        )
    details = []
    aside = {id(server) for server in facts.set_aside}
    for server in facts.servers:
        # those with the strongest digest type never do better
        chain = (
            server.any_digest
            if server.any_digest.outcome == FAILS
            else server.strongest_digest
        )
        if chain.outcome != VALIDATES and id(server) not in aside:
            details.append(ServerDetail(server, chain.reason))
    if facts.any_digest == FAILS:
        status, code = PROBLEM, FAILS
    elif facts.strongest_digest == FAILS:
        status, code = PROBLEM, FAILS_STRONGEST
    elif UNKNOWN in (facts.any_digest, facts.strongest_digest):
        status, code = SKIPPED, CANT_TELL
    else:
        status, code = PASSED, VALIDATES
    return Finding('chain', status, code, tuple(details))


def _rrsets(facts):
    '''
    The DNSKEY and SOA signatures of each server that serves the zone signed
    and the keys that count for them: for the DNSKEY records those that the DS
    records match. When there are none any will do, that's what the chain
    check is for.
    '''
    usable = _usable(facts)
    for server in _signed(facts):
        yield (
            server,
            dns.rdatatype.DNSKEY,
            server.dnskey_signatures,
            matched_keys(server, usable) or server.keys,
        )
        yield server, dns.rdatatype.SOA, server.soa_signatures, server.keys


def _check_signature(facts, check, rdtype):
    if not _signed(facts):
        return None
    details = []
    for server, covered, signatures, keys in _rrsets(facts):
        if covered != rdtype:
            continue
        # whether they check out, signature-validity has the rest
        result = signed_by([replace(s, current=True) for s in signatures], keys)
        if result == INVALID and not any(
            key in keys for s in signatures for key, _ in s.results
        ):
            result = NO_KEY
        if result != VALID:
            details.append(ServerDetail(server, result))
    reasons = {detail.reason for detail in details}
    if reasons & {INVALID, NO_KEY}:
        status, code = _severity(facts), INVALID
    elif reasons:
        status, code = SKIPPED, CANT_TELL
    else:
        status, code = PASSED, VALID
    return Finding(check, status, code, tuple(details))


def check_dnskey_signature(facts):
    '''
    ``dnskey-signature``, whether a signature over the DNSKEY records by a key
    that the DS records match checks out on every server, by any key when they
    match none, whether or not it's current:
    :data:`~octodns_dnssec_verify.validate.VALID`,
    :data:`~octodns_dnssec_verify.validate.INVALID` or :data:`CANT_TELL`. The
    details have the servers where none does and why, ``INVALID``,
    :data:`~octodns_dnssec_verify.validate.NO_KEY` when there's no signature
    by such a key, ``UNVERIFIABLE`` or ``NOT_CHECKED``.
    '''
    return _check_signature(facts, 'dnskey-signature', dns.rdatatype.DNSKEY)


def check_soa_signature(facts):
    '''
    ``soa-signature``, the same for the SOA record and any usable key.
    '''
    return _check_signature(facts, 'soa-signature', dns.rdatatype.SOA)


def expires_soon(signature, now):
    '''
    :param signature: A signature that's current.
    :type signature: Signature
    :param now: The time to judge it at, seconds since the epoch.
    :type now: int or float

    :return: Whether it expires soon enough to be worth a warning, see
             :data:`SIGNATURE_EXPIRY_WARNING`.
    :rtype: bool
    '''
    left = signature.expiration - now
    period = signature.expiration - signature.inception
    return left < SIGNATURE_EXPIRY_WARNING and left * 4 < period


def _not_current_reason(signature, now):
    if signature.expiration < now:
        return EXPIRED
    if signature.inception > now:
        return NOT_YET_VALID
    return PERIOD_TOO_LONG


def check_signature_validity(facts):
    '''
    ``signature-validity``, whether the signatures that count and check out
    are in their validity period: :data:`CURRENT`, :data:`SOME_CURRENT` when
    some server's records have no signature to judge, see the signature
    checks, :data:`NOT_CURRENT` when some records only have ones that aren't,
    :data:`EXPIRES_SOON`, :data:`LEFTOVER` when there are others that aren't
    next to one that is, or :data:`CANT_TELL` when none have or, and there's
    nothing worse, some records only have ones that aren't next to a current
    one that can't be checked.

    The details have, for each server's DNSKEY and SOA records, one signature
    that's current: of those that don't expire soon the one that lasts the
    longest, :data:`CURRENT`, or when they all do the one of them that does,
    :data:`EXPIRES_SOON`. They also have those that aren't current,
    :data:`EXPIRED`, :data:`NOT_YET_VALID` or :data:`PERIOD_TOO_LONG`.
    '''
    if not _signed(facts):
        return None
    now = facts.now
    details = []
    codes = set()
    for server, rdtype, signatures, keys in _rrsets(facts):
        valid = [
            s
            for s in signatures
            if signed_by([replace(s, current=True)], keys) == VALID
        ]
        current = signed_by(signatures, keys)
        if current == VALID:
            # it only takes one that doesn't expire soon, which isn't always the
            # one that expires last, that depends on how long they're valid
            soon, _, best = min(
                (
                    (expires_soon(s, now), -s.expiration, s)
                    for s in valid
                    if s.current
                ),
                key=lambda found: found[:2],
            )
            reason = EXPIRES_SOON if soon else CURRENT
            details.append(SignatureDetail(server, rdtype, best, reason))
            codes.add(reason)
            outside = [s for s in signatures if not s.current]
            if outside:
                codes.add(LEFTOVER)
        elif valid:
            # a current one that can't be checked may make up for them
            codes.add(NOT_CURRENT if current == INVALID else UNKNOWN)
            outside = valid
        else:
            codes.add(CANT_TELL)
            continue
        details += [
            SignatureDetail(server, rdtype, s, _not_current_reason(s, now))
            for s in outside
        ]
    if NOT_CURRENT in codes:
        status, code = _severity(facts), NOT_CURRENT
    elif EXPIRES_SOON in codes:
        status, code = WARNING, EXPIRES_SOON
    elif LEFTOVER in codes:
        status, code = WARNING, LEFTOVER
    elif UNKNOWN in codes or codes == {CANT_TELL}:
        status, code = SKIPPED, CANT_TELL
    else:
        status = PASSED
        code = SOME_CURRENT if CANT_TELL in codes else CURRENT
    return Finding('signature-validity', status, code, tuple(details))


def check_signature_algorithm(facts):
    '''
    ``signature-algorithm``, when some server's DNSKEY or SOA records are only
    signed with algorithms that validators don't support:
    :data:`~octodns_dnssec_verify.validate.FORBIDDEN_ALGORITHM` when that's
    down to RSASHA1, else
    :data:`~octodns_dnssec_verify.validate.UNSUPPORTED_ALGORITHM`. None when
    there's none. The details have those signatures, whether they check out
    isn't known.
    '''
    details = []
    for server, rdtype, signatures, _ in _rrsets(facts):
        if any(s.algorithm in SUPPORTED_ALGORITHMS for s in signatures):
            continue
        details += [
            SignatureDetail(
                server,
                rdtype,
                signature,
                (
                    FORBIDDEN_ALGORITHM
                    if signature.algorithm in FORBIDDEN_ALGORITHMS
                    else UNSUPPORTED_ALGORITHM
                ),
            )
            for signature in signatures
        ]
    if not details:
        return None
    reasons = {detail.reason for detail in details}
    code = (
        FORBIDDEN_ALGORITHM
        if FORBIDDEN_ALGORITHM in reasons
        else UNSUPPORTED_ALGORITHM
    )
    return Finding(
        'signature-algorithm', _severity(facts), code, tuple(details)
    )


#: Every check, a function of the :class:`ZoneFacts` that returns a
#: :class:`Finding`, or None when it doesn't apply.
CHECKS = (
    check_parent_ds,
    check_delegation,
    check_nameservers_answer,
    check_nameservers_signed,
    check_chain,
    check_parent_ds_keys,
    check_parent_ds_digest,
    check_dnskey_signature,
    check_soa_signature,
    check_signature_validity,
    check_signature_algorithm,
    check_dnskey_consistent,
    check_dnskey_unusable,
)


def run_checks(facts):
    '''
    :param facts: How validators see the zone, see
                  :func:`~octodns_dnssec_verify.validate.validate`.
    :type facts: ZoneFacts

    :return: What each check that applies found, most severe first.
    :rtype: tuple[Finding, ...]
    '''
    findings = [check(facts) for check in CHECKS]
    return tuple(
        sorted(
            (finding for finding in findings if finding is not None),
            key=lambda finding: STATUSES.index(finding.status),
        )
    )
