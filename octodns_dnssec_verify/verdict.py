#
# Sums up what's known of a zone as one status, and tells whether its first DS
# record can be published, without any text for users
#

from dataclasses import dataclass

from .checks import (
    ALL_SIGNED,
    CURRENT,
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
#: Every validator validates it on every nameserver, whatever the reasons are.
#: Addresses that this host has no way to at all, e.g. IPv6 ones, are left out as
#: long as their nameservers have others, see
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
#: UNVERIFIED and PENDING, some of the parent's servers serve the zone too and
#: answered with its own NS records, and it isn't known whether all of them do,
#: so the parent may have others for it, see
#: :attr:`~octodns_dnssec_verify.observe.ZoneObservation.delegation_unseen`. It
#: also blocks a first DS record.
SHARED_DELEGATION = 'shared-delegation'
#: UNVERIFIED and PENDING, a server's SOA record isn't known to have a valid and
#: current signature by a key that another one serves. Resolvers keep the DNSKEY
#: records of one and use them for what others answer (RFC 8901 section 3). It
#: also blocks a first DS record.
KEYS_NOT_SHARED = 'keys-not-shared'
#: SECURE, the parent also has a DS record for an algorithm that validators
#: don't support. One for an algorithm that's only forbidden, RSASHA1, makes it
#: UNVERIFIED for ``forbidden-algorithm``: there are validators that still use
#: those, and how they see the zone isn't worked out.
UNUSABLE_DS = 'unusable-ds'

# What blocks a first DS record, next to those above and the ones in validate
# and checks.
#: The parent doesn't delegate the zone.
NOT_DELEGATED = 'not-delegated'
#: There's no DS record to publish.
NO_CANDIDATES = 'no-candidates'
#: A server's SOA record has no valid and current signature by a key with the
#: DS record's own algorithm (RFC 4035 section 2.2). For PENDING that's so for
#: any DS record: no algorithm is known to sign the DNSKEY and the SOA records of
#: every server. With ``no-matching-key`` no key is known to sign the DNSKEY
#: records of every server.
ALGORITHM_NOT_SIGNED = 'algorithm-not-signed'
#: A signature the DS record needs expires soon, see
#: :data:`~octodns_dnssec_verify.checks.SIGNATURE_EXPIRY_WARNING`.
EXPIRES_SOON = 'expires-soon'

# The checks of what a DS record needs, and the codes with which they aren't in
# the way of one. Those that can't tell are.
_DS_NEEDS = {
    'nameservers-signed': (ALL_SIGNED,),
    'dnskey-signature': (VALID,),
    'soa-signature': (VALID,),
    'signature-validity': (CURRENT, LEFTOVER),
    'signature-algorithm': (),
}

# The checks that have more about a reason. All are about the DS records or the
# chain otherwise.
_REASON_CHECKS = {
    ALGORITHM_NOT_SIGNED: ('dnskey-signature', 'soa-signature'),
    DELEGATION_UNKNOWN: ('delegation',),
    DS_WITHOUT_DELEGATION: ('delegation',),
    DS_UNKNOWN: ('parent-ds',),
    INCOMPLETE: ('nameservers-answer',),
    KEYS_NOT_SHARED: ('dnskey-consistent',),
    NO_DS: ('parent-ds', 'nameservers-signed'),
    NO_MATCHING_KEY: ('dnskey-consistent', 'dnskey-signature'),
    NOT_ANSWERED: ('nameservers-answer',),
    SHARED_DELEGATION: ('delegation',),
    **{id: (id,) for id in _DS_NEEDS},
}
_CHAIN_CHECKS = ('chain', 'parent-ds-keys', 'parent-ds-digest')


@dataclass(frozen=True)
class Verdict:
    '''
    A zone's status.
    '''

    #: One of :data:`UNDELEGATED`, :data:`BROKEN`, :data:`UNVERIFIED`,
    #: :data:`SECURE`, :data:`PENDING` or
    #: :data:`~octodns_dnssec_verify.validate.INSECURE`.
    status: str
    #: Why, or what else there is to it.
    reasons: tuple[str, ...] = ()
    #: The findings that have more about it, most severe first.
    findings: tuple[Finding, ...] = ()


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
    signed = [server for server in facts.servers if server.signed]
    ret = []
    for server in signed:
        own = frozenset(server.keys)
        checked = {}
        for other in signed:
            keys = frozenset(other.keys)
            if keys == own:
                continue
            if keys not in checked:
                checked[keys] = soa_signatures(server, other.keys, facts.now)
            ret.append((server, other, checked[keys]))
    return ret


def _keys_not_shared(pairs):
    # those where the SOA record is fine with the server's own keys and isn't
    # known to be with the other one's, and why
    for server, other, signatures in pairs:
        if signed_by(server.soa_signatures, server.keys) != VALID:
            continue
        if _limited(signatures):
            yield server, other, CHECK_LIMIT
        elif signed_by(signatures, other.keys) != VALID:
            yield server, other, KEYS_NOT_SHARED


def _signs(signatures, keys, now):
    return signed_by(signatures, keys) == VALID


def _signs_for_long(signatures, keys, now):
    return _signature_blocker(signatures, keys, now, DNSKEY_SIGNATURE) is None


def _no_ds_works(facts, pairs, signs):
    # why there's no DS record that would work on every server. What signs
    # nothing at all on some server is left to the checks of the signatures.
    now = facts.now
    signed = [server for server in facts.servers if server.signed]
    signers = [
        {key for key in s.keys if signs(s.dnskey_signatures, [key], now)}
        for s in signed
    ]
    signers = [keys for keys in signers if keys]
    algorithms = []
    for signatures, keys in [(s.soa_signatures, s.keys) for s in signed] + [
        (signatures, other.keys) for _, other, signatures in pairs
    ]:
        by_algorithm = {}
        for key in keys:
            by_algorithm.setdefault(key.algorithm, []).append(key)
        found = {
            a for a, k in by_algorithm.items() if signs(signatures, k, now)
        }
        if found:
            algorithms.append(found)
    keys = set.intersection(*signers) if signers else set()
    if signers and not keys:
        yield NO_MATCHING_KEY
    # it has to be the DS record's, of one of those keys when there are any
    algorithms += [{key.algorithm for key in found} for found in signers]
    if keys:
        algorithms.append({key.algorithm for key in keys})
    if algorithms and not set.intersection(*algorithms):
        yield ALGORITHM_NOT_SIGNED


def _coverage_reasons(facts, pairs):
    # what the outcomes don't cover
    if not facts.complete:
        yield INCOMPLETE
    if facts.observation.delegation_unseen:
        yield SHARED_DELEGATION
    for _, _, reason in _keys_not_shared(pairs):
        yield reason


def _pending_reasons(facts, findings):
    # what's in the way of a DS record whichever it is
    pairs = _with_keys_of_others(facts)
    yield from _coverage_reasons(facts, pairs)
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
    reasons = tuple(_no_ds_works(facts, pairs, _signs))
    yield from reasons
    if not reasons and any(_no_ds_works(facts, pairs, _signs_for_long)):
        # there's one, only not for long
        yield 'signature-validity'
    if any(
        _limited(server.dnskey_signatures + server.soa_signatures)
        for server in facts.servers
    ):
        yield CHECK_LIMIT


def _unverified_reasons(facts):
    # why it isn't known that every validator validates it everywhere, when
    # none is known not to
    for server in _checked(facts):
        for chain in (server.any_digest, server.strongest_digest):
            if chain.outcome == UNKNOWN:
                yield chain.reason
    yield from _coverage_reasons(facts, _with_keys_of_others(facts))
    if any(ds.problem == FORBIDDEN_ALGORITHM for ds in facts.ds):
        yield FORBIDDEN_ALGORITHM


def _status(facts, findings):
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
            return PENDING, _pending_reasons(facts, findings)
        return INSECURE, (NO_DS,)
    reasons = tuple(_unverified_reasons(facts))
    if reasons:
        return UNVERIFIED, reasons
    if any(ds.problem == UNSUPPORTED_ALGORITHM for ds in facts.ds):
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
    status, reasons = _status(facts, findings)
    # each of them once, in order
    reasons = tuple(dict.fromkeys(reasons))
    if status == BROKEN:
        found = tuple(f for f in findings if f.status == PROBLEM)
    else:
        ids = {
            UNDELEGATED: {'delegation', 'parent-ds'},
            PENDING: {'parent-ds'},
            SECURE: {'chain'},
        }.get(status, set())
        for reason in reasons:
            ids.update(_REASON_CHECKS.get(reason, _CHAIN_CHECKS))
        found = tuple(f for f in findings if f.check in ids)
    return Verdict(status, reasons, found)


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
    if ds.problem in (FORBIDDEN_ALGORITHM, UNSUPPORTED_ALGORITHM):
        return ds.problem
    # whether another one is used instead or not
    return SHA1_DIGEST if ds.rdata.digest_type == 1 else ds.problem


def _keys_blockers(trial, suitable):
    # what's in the way when resolvers use the keys of one server for what
    # another one answers
    now = trial.now
    pairs = _with_keys_of_others(trial)
    not_shared = list(_keys_not_shared(pairs))
    for server, other, reason in not_shared:
        yield Blocker(reason, server=server, keys_from=other)
    told = [(server, other) for server, other, _ in not_shared]
    for server, other, signatures in pairs:
        if (server, other) in told:
            continue
        for ds in suitable:
            own = _soa_blocker(
                server.soa_signatures, ds, now, server.keys, KEYS_NOT_SHARED
            )
            reason = _soa_blocker(
                signatures, ds, now, other.keys, KEYS_NOT_SHARED
            )
            if own is None and reason is not None:
                yield Blocker(reason, ds, server, other)


def _blockers(trial):
    # trial is how validators would see the zone with the candidates
    observation = trial.observation
    if observation.not_delegated is not None:
        yield Blocker(NOT_DELEGATED)
    elif observation.delegation is None:
        yield Blocker(DELEGATION_UNKNOWN)
    if not trial.complete:
        yield Blocker(INCOMPLETE)
    if observation.delegation_unseen:
        yield Blocker(SHARED_DELEGATION)
    if not trial.ds:
        yield Blocker(NO_CANDIDATES)
    suitable = []
    for ds in trial.ds:
        problem = _candidate_problem(ds)
        if problem is None:
            suitable.append(ds)
        else:
            yield Blocker(problem, ds)
    for server in trial.servers:
        if any(server is s for s in trial.set_aside):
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
    yield from _keys_blockers(trial, suitable)


def first_ds(facts, candidates):
    '''
    Whether DS records can be published for a zone whose parent has none. They
    can when the zone would validate with each of them, whatever validators
    use, on every server and with the keys of any other one, every nameserver
    that the parent has was seen and checked at every address, and the
    signatures that takes are by the DS records' own algorithms and don't expire
    soon.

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
    blockers = tuple(_blockers(trial))
    if facts.ds is None:
        blockers = (Blocker(DS_UNKNOWN), *blockers)
    return FirstDs(trial.ds, blockers)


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
