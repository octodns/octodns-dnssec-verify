#
# Sums up what's known of a zone as one status, and tells whether its first DS
# record can be published, without any text for users
#

from collections import Counter
from dataclasses import dataclass

from .checks import (
    ALL_SIGNED,
    CURRENT,
    FAMILY_UNREACHABLE,
    LEFTOVER,
    PROBLEM,
    SHA1_DIGEST,
    Finding,
    _expires_soon,
    matched_keys,
    run_checks,
)
from .validate import (
    CHECK_LIMIT,
    DNSKEY_SIGNATURE,
    DS_UNKNOWN,
    FAILS,
    FORBIDDEN_ALGORITHM,
    INSECURE,
    INVALID,
    NO_DS,
    NO_MATCHING_KEY,
    NO_USABLE_DS,
    NOT_ANSWERED,
    NOT_CHECKED,
    SIGNATURE_UNVERIFIABLE,
    UNKNOWN,
    UNSIGNED,
    UNSUPPORTED_ALGORITHM,
    UNVERIFIABLE,
    VALID,
    DsFacts,
    ServerFacts,
    ZoneFacts,
    signed_by,
    soa_signatures,
    validate,
    with_ds_for,
)

# The statuses a verdict can have, next to validate's INSECURE: validators don't
# validate it, it isn't signed or no DS record is one they use.
#: The parent doesn't delegate the zone.
UNDELEGATED = 'undelegated'
#: Validators fail it on a server that answered, all of them or those that only
#: use DS records of the strongest digest type.
BROKEN = 'broken'
#: It can't be told.
UNVERIFIED = 'unverified'
#: It's signed, the parent has no DS records, so it isn't validated.
PENDING = 'pending'
#: Every validator validates it on every nameserver that was found, whatever the
#: reasons are.
#: They're taken not to use the algorithms 5 and 7, RSASHA1 (RFC 9905).
#: Addresses that this host has no route to, when that's all of the zone's IPv6
#: or IPv4 ones, are left out as long as their nameservers have others that
#: answered. That's in the reasons then, see
#: :attr:`~octodns_dnssec_verify.validate.ZoneFacts.set_aside`.
SECURE = 'secure'

# Why, next to the reasons in validate and, for PENDING, the ids of checks.
#: UNDELEGATED, the parent has DS records for it all the same.
DS_WITHOUT_DELEGATION = 'ds-without-delegation'
#: BROKEN, on every server that answered enough to tell.
FAILS_ON_ALL = 'fails-on-all'
#: BROKEN, on some of them.
FAILS_ON_SOME = 'fails-on-some'
#: UNVERIFIED, it isn't known whether the parent delegates it, or to what.
DELEGATION_UNKNOWN = 'delegation-unknown'
#: BROKEN, for validators that only use DS records of the strongest digest type.
#: The others aren't known to fail it.
STRONGEST_FAILS = 'strongest-fails'
#: UNVERIFIED and PENDING, not every address of every nameserver is covered, see
#: :attr:`~octodns_dnssec_verify.validate.ZoneFacts.complete`.
INCOMPLETE = 'incomplete'
#: UNVERIFIED and PENDING, the parent's servers serve the zone too and answered with
#: its own NS records, so the nameservers and addresses that the parent has for
#: it weren't seen, see
#: :attr:`~octodns_dnssec_verify.observe.ZoneObservation.shared`. It also blocks
#: a first DS record.
SHARED_DELEGATION = 'shared-delegation'
#: UNVERIFIED and PENDING, a server's SOA record isn't known to have a valid and
#: current signature by a key that another one serves. Resolvers keep the DNSKEY
#: records of one and use them for what others answer (RFC 8901 section 3). It
#: also blocks a first DS record.
KEYS_NOT_SHARED = 'keys-not-shared'
#: SECURE, the parent also has a DS record for an algorithm that validators
#: don't support, or mustn't use (RSASHA1). Older ones that still use the latter
#: validate the zone too, as long as they take any DS record that works
#: (RFC 6840 section 5.11).
UNUSABLE_DS = 'unusable-ds'

# What blocks a first DS record, next to those above and the ones in validate
# and checks.
#: The parent doesn't delegate the zone.
NOT_DELEGATED = 'not-delegated'
#: There's no DS record to publish.
NO_CANDIDATES = 'no-candidates'
#: A server's SOA record has no valid and current signature by a key with the
#: DS record's own algorithm (RFC 4035 section 2.2). For PENDING that's about
#: the DS record that the least is in the way of, :attr:`Verdict.closest`, as is
#: ``no-matching-key``: its key isn't known to sign the DNSKEY records of every
#: server. Another key or algorithm may, with more in the way otherwise.
ALGORITHM_NOT_SIGNED = 'algorithm-not-signed'
#: A signature the DS record needs expires soon, see
#: :data:`~octodns_dnssec_verify.checks.SIGNATURE_EXPIRY_WARNING`.
EXPIRES_SOON = 'expires-soon'

# What makes validators disregard a DS record whatever its digest
_UNUSABLE_ALGORITHMS = (FORBIDDEN_ALGORITHM, UNSUPPORTED_ALGORITHM)

# The checks of what a DS record needs, and the codes with which they aren't in
# the way of one. Those that can't tell are.
_DS_NEEDS = {
    'nameservers-signed': (ALL_SIGNED,),
    'dnskey-signature': (VALID,),
    'soa-signature': (VALID,),
    'signature-validity': (CURRENT, LEFTOVER),
    'signature-algorithm': (),
}

_CHAIN_CHECKS = ('chain', 'parent-ds-keys', 'parent-ds-digest')

# The checks that have more about a reason. All are about the DS records or the
# chain otherwise.
_REASON_CHECKS = {
    ALGORITHM_NOT_SIGNED: ('dnskey-signature', 'soa-signature'),
    DELEGATION_UNKNOWN: ('delegation',),
    DS_WITHOUT_DELEGATION: ('delegation',),
    DS_UNKNOWN: ('parent-ds',),
    FAMILY_UNREACHABLE: ('nameservers-answer',),
    INCOMPLETE: ('nameservers-answer',),
    KEYS_NOT_SHARED: ('dnskey-consistent',),
    NO_DS: ('parent-ds', 'nameservers-signed'),
    NO_MATCHING_KEY: ('dnskey-consistent', 'dnskey-signature'),
    NOT_ANSWERED: ('nameservers-answer',),
    SHARED_DELEGATION: ('delegation',),
    SIGNATURE_UNVERIFIABLE: (
        *_CHAIN_CHECKS,
        'dnskey-signature',
        'soa-signature',
    ),
    **{id: (id,) for id in _DS_NEEDS},
}


@dataclass(frozen=True)
class Verdict:
    '''
    A zone's status.
    '''

    #: One of :data:`UNDELEGATED`, :data:`BROKEN`, :data:`UNVERIFIED`,
    #: :data:`SECURE`, :data:`PENDING` or
    #: :data:`~octodns_dnssec_verify.validate.INSECURE`.
    status: str
    #: Why, or what else there is to it. :data:`SECURE` can only have
    #: :data:`UNUSABLE_DS` and
    #: :data:`~octodns_dnssec_verify.checks.FAMILY_UNREACHABLE`. The latter is
    #: a note that never makes a difference to the status, nor to whether a
    #: first DS record can be published: some addresses weren't checked, see
    #: :attr:`~octodns_dnssec_verify.validate.ZoneFacts.set_aside`. Without any
    #: but that, one can be published for a :data:`PENDING` zone.
    reasons: tuple[str, ...] = ()
    #: The findings that have more about it, most severe first.
    findings: tuple[Finding, ...] = ()
    #: For :data:`PENDING`, the DS record that the reasons are about, a SHA-256
    #: one for one of the zone's keys: the one that the least is in the way of.
    #: They may differ for others. None when nothing is in the way, or when no
    #: key is known to sign the DNSKEY records.
    closest: DsFacts | None = None


@dataclass(frozen=True)
class Blocker:
    '''
    Something that keeps a zone's first DS record from being published.
    '''

    reason: str
    #: The DS record it's about, None when it's all of them.
    ds: DsFacts | None = None
    #: The server it's about, None when it's the zone.
    server: ServerFacts | None = None
    #: Another server, when it's about using the keys that one serves for what
    #: :attr:`server` answers.
    keys_from: ServerFacts | None = None


@dataclass(frozen=True)
class FirstDs:
    '''
    Whether DS records can be published as a zone's first.
    '''

    #: The records that were looked at.
    candidates: tuple[DsFacts, ...]
    #: What's in the way, everything that is.
    blockers: tuple[Blocker, ...]
    #: What to know about it that isn't in the way, :data:`FAMILY_UNREACHABLE`
    #: or nothing.
    notes: tuple[str, ...] = ()

    @property
    def go(self):
        '''
        Whether nothing is. What isn't known is.
        '''
        return not self.blockers


@dataclass(frozen=True)
class Evaluation:
    '''
    All that's worked out about a zone, see :func:`evaluate`.
    '''

    facts: ZoneFacts
    findings: tuple[Finding, ...]
    verdict: Verdict
    #: None when it wasn't asked for or the parent has DS records.
    first_ds: FirstDs | None = None


def _checked(facts):
    return [server for server in facts.servers if server.signed is not None]


def _unknown_reasons(facts):
    # what's missing to tell anything at all
    observation = facts.observation
    if observation.delegation is None:
        yield DELEGATION_UNKNOWN
    if facts.ds is None:
        yield DS_UNKNOWN
    if observation.delegation is not None and not _checked(facts):
        yield NOT_ANSWERED


def _limited(signatures):
    # whether validators may give up on them, or one that it takes wasn't
    # checked
    return any(s.current and s.limited for s in signatures)


def _with_keys_of_others(facts):
    '''
    What validators make of each server's SOA record with the DNSKEY records
    that they have from another one. Those with the same keys as the server
    itself make no difference and are left out, and each distinct set of keys
    is only checked once for a server.

    :return: The server, the other one, and the signatures over the former's
             SOA record as checked with the latter's keys.
    :rtype: list[tuple[ServerFacts, ServerFacts, tuple[Signature, ...]]]
    '''
    signed = [
        (server, frozenset(server.keys))
        for server in facts.servers
        if server.signed
    ]
    ret = []
    for server, own in signed:
        checked = {}
        for other, keys in signed:
            if keys == own:
                continue
            if keys not in checked:
                checked[keys] = soa_signatures(server, other.keys, facts.now)
            ret.append((server, other, checked[keys]))
    return ret


def _keys_not_shared(pairs):
    # those where the SOA record isn't known to be fine with the other one's
    # keys, and why. When it's not with the server's own either that's only
    # told when there's a limit, which stays when the rest is put right.
    fine = {}
    for server, other, signatures in pairs:
        if id(server) not in fine:
            fine[id(server)] = (
                signed_by(server.soa_signatures, server.keys) == VALID
            )
        if _limited(signatures):
            yield server, other, CHECK_LIMIT
        elif fine[id(server)] and signed_by(signatures, other.keys) != VALID:
            yield server, other, KEYS_NOT_SHARED


def _coverage_reasons(facts, pairs):
    # what the outcomes don't cover
    if not facts.complete:
        yield INCOMPLETE
    if facts.observation.shared:
        yield SHARED_DELEGATION
    for _, _, reason in _keys_not_shared(pairs):
        yield reason


def _ds_keys(facts):
    # the keys to try a DS record for, the usable ones that sign some server's
    # DNSKEY records, each after the number of servers where it doesn't
    signed = [server for server in facts.servers if server.signed]
    count = Counter(
        key
        for server in signed
        for key in set(server.keys)
        if signed_by(server.dnskey_signatures, [key]) == VALID
    )
    return sorted(
        ((len(signed) - n, key) for key, n in count.items()),
        key=lambda found: (found[0], found[1].rdata),
    )


def _closest_ds(facts):
    '''
    The DS record that the least is in the way of, among those for the keys
    that a zone has.

    Every server has no more than MAX_SIGNATURES * MAX_KEYS keys that are known
    to sign its DNSKEY records, so that's how many there are at worst for each
    of them. What takes the most, one server's keys with what another one
    answers, is only looked at once for each algorithm.

    :return: The DS record, None when no key signs, and what's in the way as
             :func:`first_ds` has it, but for which of the DS records with the
             same algorithm it names.
    :rtype: tuple[DsFacts or None, tuple[Blocker, ...]]
    '''
    pairs = _with_keys_of_others(facts)
    not_shared = list(_keys_not_shared(pairs))
    by_algorithm = {}
    closest = best = None
    for not_signed, key in _ds_keys(facts):
        # there's at least one for each of those servers
        if best is not None and not_signed >= len(best):
            break
        trial = with_ds_for(facts, key)
        (ds,) = trial.ds
        if key.algorithm not in by_algorithm:
            by_algorithm[key.algorithm] = tuple(
                _keys_blockers(trial, pairs, not_shared, trial.ds)
            )
        found = (*_blockers(trial), *by_algorithm[key.algorithm])
        if best is None or len(found) < len(best):
            closest, best = ds, found
    if best is None:
        # it's what's in the way whichever it is
        best = (
            *_blockers(facts),
            *_keys_blockers(facts, pairs, not_shared, ()),
        )
    return closest, best


def _pending_reason(blocker):
    # what a blocker is as a reason of the verdict, None when it's one that
    # _pending_reasons has from the server's signatures
    server = blocker.server
    if blocker.reason == DNSKEY_SIGNATURE:
        # others sign there
        if signed_by(server.dnskey_signatures, server.keys) == VALID:
            return NO_MATCHING_KEY
        return None
    if blocker.reason == ALGORITHM_NOT_SIGNED:
        if signed_by(server.soa_signatures, server.keys) == VALID:
            return ALGORITHM_NOT_SIGNED
        return None
    if blocker.reason == KEYS_NOT_SHARED and blocker.ds is not None:
        # only for that algorithm
        return ALGORITHM_NOT_SIGNED
    return {
        EXPIRES_SOON: 'signature-validity',
        # nothing signs the DNSKEY records of any server
        NO_CANDIDATES: None,
        NOT_ANSWERED: INCOMPLETE,
        UNSIGNED: 'nameservers-signed',
    }.get(blocker.reason, blocker.reason)


def _pending_reasons(facts, findings, blockers):
    # There are none exactly when there's a DS record that first_ds has nothing
    # against, blockers are the ones of the closest. Whatever's added here is
    # only to say more about them.
    if not blockers:
        return
    for blocker in blockers:
        reason = _pending_reason(blocker)
        if reason is not None:
            yield reason
    for finding in findings:
        fine = _DS_NEEDS.get(finding.check)
        if fine is not None and finding.code not in fine:
            yield finding.check
    if any(
        signed_by(signatures, server.keys) != VALID
        for server in facts.servers
        if server.signed
        for signatures in (server.dnskey_signatures, server.soa_signatures)
    ):
        # its code may be about others that are only left over
        yield 'signature-validity'


def _unverified_reasons(facts):
    # why it isn't known that every validator validates it everywhere, when
    # none is known not to
    for server in _checked(facts):
        for chain in (server.any_digest, server.strongest_digest):
            if chain.outcome == UNKNOWN:
                yield chain.reason
    yield from _coverage_reasons(facts, _with_keys_of_others(facts))


def _notes(facts):
    return (FAMILY_UNREACHABLE,) if facts.set_aside else ()


def _status(facts):
    if facts.observation.not_delegated is not None:
        return UNDELEGATED, (DS_WITHOUT_DELEGATION,) if facts.ds else ()
    checked = _checked(facts)
    if facts.any_digest == FAILS:
        everywhere = all(s.any_digest.outcome == FAILS for s in checked)
        return BROKEN, (FAILS_ON_ALL if everywhere else FAILS_ON_SOME,)
    if facts.strongest_digest == FAILS:
        return BROKEN, (STRONGEST_FAILS,)
    unknown = tuple(_unknown_reasons(facts))
    if unknown:
        return UNVERIFIED, unknown
    if facts.any_digest == INSECURE:
        if facts.ds:
            return INSECURE, (NO_USABLE_DS,)
        if any(server.signed for server in checked):
            return PENDING, ()
        return INSECURE, (NO_DS,)
    reasons = tuple(_unverified_reasons(facts))
    if reasons:
        return UNVERIFIED, reasons
    if any(ds.problem in _UNUSABLE_ALGORITHMS for ds in facts.ds):
        return SECURE, (UNUSABLE_DS,)
    return SECURE, ()


def judge(facts, findings):
    '''
    Sum up what's known of a zone. That it isn't delegated comes first, then
    that some validators fail it on a server, then what isn't known, and then
    the rest. It's only :data:`SECURE` when every validator is known to
    validate it on every nameserver, so that can be relied on without looking
    at the reasons.

    :param facts: How validators see the zone.
    :type facts: ZoneFacts
    :param findings: What :func:`~octodns_dnssec_verify.checks.run_checks`
                     found for them.
    :type findings: tuple[Finding, ...]

    :rtype: Verdict
    '''
    # A finding that's a problem always makes it BROKEN. With UNDELEGATED first
    # that relies on observe, which has no servers for a zone that isn't
    # delegated, so there are none to find a problem on.
    status, reasons = _status(facts)
    closest = None
    if status == PENDING:
        ds, blockers = _closest_ds(facts)
        reasons = _pending_reasons(facts, findings, blockers)
        closest = ds if blockers else None
    # each of them once, in order, and last what makes no difference to any
    # status
    notes = _notes(facts)
    reasons = tuple(dict.fromkeys((*reasons, *notes)))
    if status == BROKEN:
        ids = {check for note in notes for check in _REASON_CHECKS[note]}
        found = tuple(
            f for f in findings if f.status == PROBLEM or f.check in ids
        )
    else:
        ids = {
            UNDELEGATED: {'delegation', 'parent-ds'},
            PENDING: {'parent-ds'},
            SECURE: {'chain'},
        }.get(status, set())
        for reason in reasons:
            ids.update(_REASON_CHECKS.get(reason, _CHAIN_CHECKS))
        found = tuple(f for f in findings if f.check in ids)
    return Verdict(status, reasons, found, closest)


def _signature_blocker(signatures, keys, now, missing):
    # why a set of records isn't, or not for long, signed by any of the keys,
    # None when it is
    result = signed_by(signatures, keys)
    if result != VALID:
        return {
            INVALID: missing,
            NOT_CHECKED: CHECK_LIMIT,
            UNVERIFIABLE: SIGNATURE_UNVERIFIABLE,
        }[result]
    if all(
        _expires_soon(s, now)
        for s in signatures
        if signed_by([s], keys) == VALID
    ):
        return EXPIRES_SOON
    return None


def _soa_blocker(signatures, ds, now, keys, missing):
    # some validators only support the DS record's algorithm
    same = [key for key in keys if key.algorithm == ds.rdata.algorithm]
    return _signature_blocker(signatures, same, now, missing)


def _server_blockers(server, ds, now):
    # why a DS record on its own won't do on a server that serves the zone
    # signed
    matched = matched_keys(server, [ds])
    if not matched:
        return {NO_MATCHING_KEY}
    return {
        _signature_blocker(
            server.dnskey_signatures, matched, now, DNSKEY_SIGNATURE
        ),
        _soa_blocker(
            server.soa_signatures, ds, now, server.keys, ALGORITHM_NOT_SIGNED
        ),
    } - {None}


def _candidate_problem(ds):
    if ds.problem in _UNUSABLE_ALGORITHMS:
        return ds.problem
    # whether another one is used instead or not
    return SHA1_DIGEST if ds.rdata.digest_type == 1 else ds.problem


def _suitable(trial):
    return [ds for ds in trial.ds if _candidate_problem(ds) is None]


def _keys_blockers(trial, pairs, not_shared, suitable):
    # What's in the way when resolvers use the keys of one server for what
    # another one answers. Of the DS records only their algorithms matter. With
    # many servers there are a lot of pairs, so it's all by their ids, comparing
    # servers compares everything that they answered.
    now = trial.now
    for server, other, reason in not_shared:
        yield Blocker(reason, server=server, keys_from=other)
    told = {(id(server), id(other)) for server, other, _ in not_shared}
    for ds in suitable:
        own = {
            id(server): _soa_blocker(
                server.soa_signatures, ds, now, server.keys, KEYS_NOT_SHARED
            )
            for server in trial.servers
        }
        for server, other, signatures in pairs:
            if (id(server), id(other)) in told or own[id(server)] is not None:
                continue
            reason = _soa_blocker(
                signatures, ds, now, other.keys, KEYS_NOT_SHARED
            )
            if reason is not None:
                yield Blocker(reason, ds, server, other)


def _blockers(trial):
    # What's in the way but for _keys_blockers. Trial is the zone with the
    # candidates.
    observation = trial.observation
    if observation.not_delegated is not None:
        yield Blocker(NOT_DELEGATED)
    elif observation.delegation is None:
        yield Blocker(DELEGATION_UNKNOWN)
    if not trial.complete:
        yield Blocker(INCOMPLETE)
    if observation.shared:
        yield Blocker(SHARED_DELEGATION)
    if not trial.ds:
        yield Blocker(NO_CANDIDATES)
    for ds in trial.ds:
        problem = _candidate_problem(ds)
        if problem is not None:
            yield Blocker(problem, ds)
    suitable = _suitable(trial)
    aside = {id(server) for server in trial.set_aside}
    for server in trial.servers:
        if id(server) in aside:
            continue
        if server.signed:
            found = [
                Blocker(reason, ds, server)
                for ds in suitable
                for reason in sorted(_server_blockers(server, ds, trial.now))
            ]
        else:
            reason = NOT_ANSWERED if server.signed is None else UNSIGNED
            found = [Blocker(reason, server=server)]
        yield from found
        # whatever else there is, unless one already ran into it
        if _limited(
            server.dnskey_signatures + server.soa_signatures
        ) and CHECK_LIMIT not in {b.reason for b in found}:
            yield Blocker(CHECK_LIMIT, server=server)


def first_ds(facts, candidates):
    '''
    Whether DS records can be published for a zone whose parent has none. They
    can when the zone would validate with each of them, whatever validators
    use, on every server and with the keys of any other one, every nameserver
    that was found was checked at every address, and the signatures that takes
    are by the DS records' own algorithms and don't expire soon.

    Addresses that this host has no route to are the exception, when that's all
    of the zone's IPv6 ones, or IPv4 ones, and their nameservers answered at
    another one. See :attr:`FirstDs.notes`.

    :param facts: How validators see the zone now.
    :type facts: ZoneFacts
    :param candidates: The RDATA text of the DS records that would be
                       published, all together.
    :type candidates: iterable of str

    :return: What's in the way. None when the parent has DS records, adding to
             or replacing those is another question.
    :rtype: FirstDs or None

    :raises dns.exception.DNSException: When a candidate isn't valid RDATA
                                        text.
    '''
    if facts.ds:
        return None
    trial = validate(facts.observation, candidates, facts.now)
    pairs = _with_keys_of_others(trial)
    not_shared = list(_keys_not_shared(pairs))
    blockers = (
        *_blockers(trial),
        *_keys_blockers(trial, pairs, not_shared, _suitable(trial)),
    )
    if facts.ds is None:
        blockers = (Blocker(DS_UNKNOWN), *blockers)
    return FirstDs(trial.ds, blockers, _notes(facts))


def evaluate(observation, parent_ds, now, candidates=None):
    '''
    Work out all there is to know about a zone from what was seen of it. It
    makes no queries.

    :param observation: What was seen of the zone, see
                        :func:`~octodns_dnssec_verify.observe.observe`.
    :type observation: ZoneObservation
    :param parent_ds: The RDATA text of the zone's DS records at its parent,
                      None when they couldn't be looked up, see
                      :func:`~octodns_dnssec_verify.validate.validate`. When
                      the parent's servers said that the name doesn't exist
                      that's taken for there being none.
    :type parent_ds: iterable of str or None
    :param now: The time to judge the signatures at, seconds since the epoch.
    :type now: int or float
    :param candidates: The RDATA text of the DS records that would be the
                       zone's first, see :func:`first_ds`. None not to look
                       at that.
    :type candidates: iterable of str or None

    :rtype: Evaluation

    :raises dns.exception.DNSException: When a DS record isn't valid RDATA
                                        text.
    '''
    not_delegated = observation.not_delegated
    if (
        parent_ds is None
        and not_delegated is not None
        and not not_delegated.exists
    ):
        parent_ds = ()
    facts = validate(observation, parent_ds, now)
    findings = run_checks(facts)
    return Evaluation(
        facts=facts,
        findings=findings,
        verdict=judge(facts, findings),
        first_ds=None if candidates is None else first_ds(facts, candidates),
    )
