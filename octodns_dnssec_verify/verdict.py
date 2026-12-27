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
    VALIDATES,
    DsFacts,
    ServerFacts,
    ZoneFacts,
    signed_by,
    validate,
)

# The statuses a verdict can have, next to validate's INSECURE: validators don't
# validate it, it isn't signed or no DS record is one they use.
#: The parent doesn't delegate the zone.
UNDELEGATED = 'undelegated'
#: Validators fail it on a server that answered.
BROKEN = 'broken'
#: It can't be told.
UNVERIFIED = 'unverified'
#: It's signed, the parent has no DS records, so it isn't validated.
PENDING = 'pending'
#: Validators validate it, all of them and everywhere only when the verdict has
#: no reasons.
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
#: SECURE, validators that only use DS records of the strongest digest type
#: fail it, or UNVERIFIED next to why it is for the others.
STRONGEST_FAILS = 'strongest-fails'
#: SECURE and PENDING, not every address of every nameserver is covered, see
#: :attr:`~octodns_dnssec_verify.validate.ZoneFacts.complete`.
INCOMPLETE = 'incomplete'
#: SECURE, the parent also has a DS record for an algorithm that's taken not to
#: be used. How validators that do use it see the zone isn't known.
UNUSABLE_DS = 'unusable-ds'

# What blocks a first DS record, next to those above and the ones in validate
# and checks.
#: The parent doesn't delegate the zone.
NOT_DELEGATED = 'not-delegated'
#: There's no DS record to publish.
NO_CANDIDATES = 'no-candidates'
#: A server's SOA record has no valid and current signature by a key with the
#: DS record's own algorithm (RFC 4035 section 2.2).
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
    DELEGATION_UNKNOWN: ('delegation',),
    DS_WITHOUT_DELEGATION: ('delegation',),
    DS_UNKNOWN: ('parent-ds',),
    INCOMPLETE: ('nameservers-answer',),
    NO_DS: ('parent-ds', 'nameservers-signed'),
    NOT_ANSWERED: ('nameservers-answer',),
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
    #: Why, or what limits it. A :data:`SECURE` one without any is the only one
    #: that says all validators validate the zone on all its nameservers.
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


def _pending_reasons(facts, findings):
    # what's in the way of a DS record whichever it is
    if not facts.complete:
        yield INCOMPLETE
    for finding in findings:
        fine = _DS_NEEDS.get(finding.check)
        if fine is not None and finding.code not in fine:
            yield finding.check
    if any(
        signature.current and signature.limited
        for server in facts.servers
        for signature in server.dnskey_signatures + server.soa_signatures
    ):
        yield CHECK_LIMIT


def _secure_reasons(facts):
    if facts.strongest_digest == FAILS:
        yield STRONGEST_FAILS
    if not facts.complete:
        yield INCOMPLETE
    if any(
        ds.problem in (FORBIDDEN_ALGORITHM, UNSUPPORTED_ALGORITHM)
        for ds in facts.ds
    ):
        yield UNUSABLE_DS


def _chain_reasons(facts):
    if facts.strongest_digest == FAILS:
        yield STRONGEST_FAILS
    for server in _checked(facts):
        for chain in (server.any_digest, server.strongest_digest):
            if chain.outcome == UNKNOWN:
                yield chain.reason


def _status(facts, findings):
    if facts.observation.not_delegated is not None:
        return UNDELEGATED, (DS_WITHOUT_DELEGATION,) if facts.ds else ()
    checked = _checked(facts)
    if facts.any_digest == FAILS:
        everywhere = all(s.any_digest.outcome == FAILS for s in checked)
        return BROKEN, (FAILS_ON_ALL if everywhere else FAILS_ON_SOME,)
    unknown = tuple(_unknown_reasons(facts))
    if unknown:
        return UNVERIFIED, unknown
    if facts.any_digest == INSECURE:
        if facts.ds:
            return INSECURE, (NO_USABLE_DS,)
        if any(server.signed for server in checked):
            return PENDING, _pending_reasons(facts, findings)
        return INSECURE, (NO_DS,)
    if facts.any_digest == VALIDATES and facts.strongest_digest != UNKNOWN:
        return SECURE, _secure_reasons(facts)
    return UNVERIFIED, _chain_reasons(facts)


def judge(facts, findings):
    '''
    Sum up what's known of a zone. That a server fails comes before what isn't
    known, and that before the rest. It's only :data:`SECURE` when it's known to
    validate, what limits that is in the reasons.

    :param facts: How validators see the zone.
    :type facts: ZoneFacts
    :param findings: What :func:`~octodns_dnssec_verify.checks.run_checks`
                     found for them.
    :type findings: tuple[Finding, ...]

    :rtype: Verdict
    '''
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


def _server_blockers(server, ds, now):
    # why a DS record on its own won't do on a server that serves the zone
    # signed
    matched = matched_keys(server, [ds])
    if not matched:
        return {NO_MATCHING_KEY}
    same = [key for key in server.keys if key.algorithm == ds.rdata.algorithm]
    return {
        _signature_blocker(
            server.dnskey_signatures, matched, now, DNSKEY_SIGNATURE
        ),
        _signature_blocker(
            server.soa_signatures, same, now, ALGORITHM_NOT_SIGNED
        ),
    } - {None}


def _candidate_problem(ds):
    if ds.problem in (FORBIDDEN_ALGORITHM, UNSUPPORTED_ALGORITHM):
        return ds.problem
    # whether another one is used instead or not
    return SHA1_DIGEST if ds.rdata.digest_type == 1 else ds.problem


def _blockers(trial):
    # trial is how validators would see the zone with the candidates
    observation = trial.observation
    if observation.not_delegated is not None:
        yield Blocker(NOT_DELEGATED)
    elif observation.delegation is None:
        yield Blocker(DELEGATION_UNKNOWN)
    if not trial.complete:
        yield Blocker(INCOMPLETE)
    if not trial.ds:
        yield Blocker(NO_CANDIDATES)
    suitable = []
    unsuitable = not trial.ds
    for ds in trial.ds:
        problem = _candidate_problem(ds)
        if problem is None:
            suitable.append(ds)
        else:
            unsuitable = True
            yield Blocker(problem, ds)
    for server in trial.servers:
        if not server.signed:
            reason = NOT_ANSWERED if server.signed is None else UNSIGNED
            yield Blocker(reason, server=server)
            continue
        found = [
            Blocker(reason, ds, server)
            for ds in suitable
            for reason in sorted(_server_blockers(server, ds, trial.now))
        ]
        yield from found
        # it's never better than any_digest
        chain = server.strongest_digest
        if not found and not unsuitable and chain.outcome != VALIDATES:
            # they're fine one by one and it still isn't known to validate
            yield Blocker(chain.reason, server=server)


def first_ds(facts, candidates):
    '''
    Whether DS records can be published for a zone whose parent has none. They
    can when the zone would validate with each of them, whatever validators
    use, on every server, every nameserver was checked at every address, and
    the signatures that takes are by the DS records' own algorithms and don't
    expire soon.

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
