#
# What the DNS providers that sign a zone say about its keys: which DS records
# would be its first and whether its nameservers serve those keys. It makes no
# DNS queries, and like checks it has no text for users.
#

from dataclasses import dataclass, replace

import dns.exception
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
from dns.rdtypes.ANY.DNSKEY import DNSKEY
from dns.rdtypes.ANY.DS import DS

from octodns.provider.base import BaseProvider, DnssecKeyState

from .checks import (
    CANT_TELL,
    DIFFERENT,
    INFO,
    PASSED,
    SAME,
    SKIPPED,
    STATUSES,
    WARNING,
    Finding,
)
from .validate import UNKNOWN_DIGEST_TYPE, ServerFacts, ds_matches
from .verdict import NO_CANDIDATES

#: No provider that signs the zone reports its keys. That's nothing out of the
#: ordinary, some never do.
KEYS_NOT_REPORTED = 'keys-not-reported'
#: All that differs is that some can't be compared.
CANT_COMPARE = 'cant-compare'

# Why a key is in the details.
#: The provider has it in the zone's DNSKEY records, the server doesn't.
NOT_SERVED = 'not-served'
#: The server serves it, no provider reports it.
NOT_REPORTED = 'not-reported'

# Why there's no DS record to publish as the zone's first, by what one of its
# providers says. All of them have to be ready for one.
#: The provider doesn't sign the zone.
NOT_SIGNING = 'not-signing'
#: It isn't known whether it does.
SIGNING_UNKNOWN = 'signing-unknown'
#: It's still changing how it signs the zone.
IN_PROGRESS = 'in-progress'
#: It's about to stop signing it.
WITHDRAWING = 'withdrawing'
#: Core says that it isn't ready for another reason.
NOT_READY = 'not-ready'
#: What it says couldn't be looked up.
PROVIDER_FAILED = 'provider-lookup-failed'
#: Its keys aren't used for signing, or aren't at another provider.
KEYS_NOT_IN_USE = 'keys-not-in-use'
#: It has no keys that core has DS records for.
KEYS_WITHOUT_DS = 'keys-without-ds'
#: More than one can sign the zone. Core has no DS record to publish then, their
#: keys aren't coordinated.
SEVERAL_SIGNERS = 'several-signers'

_SEP_FLAG = 1
# None is for a key that no more is known of than that it's published by the
# provider
_IN_USE = (DnssecKeyState.ACTIVE, None)
_SHA256 = 2
_SHA384 = 4
# the ones that ds_matches can compute
_COMPUTED = {1, _SHA256, _SHA384}


class InvalidRecordError(Exception):
    '''
    A provider reports a record that can't be read.
    '''

    def __init__(self, provider, rdtype, record, error):
        super().__init__(str(error))
        #: The provider's id in the config.
        self.provider = provider
        #: The record's type and RDATA text.
        self.rdtype = rdtype
        self.record = record


@dataclass(frozen=True)
class ProviderKey:
    '''
    A key that a provider reports for a zone.
    '''

    #: The provider's id in the config.
    provider: str
    key_tag: int
    algorithm: int
    #: ``active``, ``published``, ``retired``, ``unpublished``, or None when
    #: it's in the zone's DNSKEY records and the provider can't tell more, see
    #: :class:`octodns.provider.base.DnssecKeyState`.
    state: str | None
    #: None when the provider only reports the key's DS records.
    dnskey: DNSKEY | None
    #: None of them for a key that a DS record isn't meant for.
    ds: tuple[DS, ...]

    @property
    def expected(self):
        '''
        Whether nameservers should serve it. They may or may not while it's
        retired.
        '''
        return self.state not in (
            DnssecKeyState.RETIRED,
            DnssecKeyState.UNPUBLISHED,
        )

    def is_key(self, zone_name, key):
        '''
        :param zone_name: The zone's name.
        :type zone_name: dns.name.Name
        :param key: A key that a server serves.
        :type key: ~octodns_dnssec_verify.validate.Key

        :return: Whether that's this one, None when it may be but there are
                 only DS records with digests that can't be computed here.
        :rtype: bool or None
        '''
        if self.dnskey is not None:
            return self.dnskey == key.rdata
        if (self.key_tag, self.algorithm) != (key.key_tag, key.algorithm):
            return False
        if not any(ds.digest_type in _COMPUTED for ds in self.ds):
            return None
        return any(ds_matches(zone_name, ds, key) for ds in self.ds)


@dataclass(frozen=True)
class ProviderDetail:
    '''
    A provider whose keys for the zone aren't known.
    '''

    provider: str
    #: What went wrong, None when it just doesn't report any. May quote the
    #: provider's API, escape it before showing it.
    error: str | None = None


@dataclass(frozen=True)
class ProviderKeyDetail:
    '''
    A key that only the provider or only the server has, or may have.
    '''

    server: ServerFacts
    key_tag: int
    algorithm: int
    #: :data:`NOT_SERVED`, :data:`NOT_REPORTED`, or
    #: :data:`~octodns_dnssec_verify.validate.UNKNOWN_DIGEST_TYPE` for one that
    #: may be served
    reason: str
    #: The one that reports it, None for :data:`NOT_REPORTED`.
    provider: str | None = None


@dataclass(frozen=True)
class ProviderBlocker:
    '''
    Something at a provider that keeps a zone's first DS record from being
    published.
    '''

    reason: str
    #: The provider's id in the config, the first one's for
    #: :data:`SEVERAL_SIGNERS`.
    provider: str
    #: What went wrong, for :data:`PROVIDER_FAILED`. May quote the provider's API,
    #: escape it before showing it.
    error: str | None = None
    #: The other ones' for :data:`SEVERAL_SIGNERS`.
    others: tuple[str, ...] = ()


@dataclass(frozen=True)
class ProviderKeys:
    '''
    What's known of a zone's keys from the providers that sign it.
    '''

    keys: tuple[ProviderKey, ...]
    #: The providers that aren't known to have reported all of theirs.
    unknown: tuple[ProviderDetail, ...]
    #: The RDATA text of the DS records that would be the zone's first, see
    #: :func:`~octodns_dnssec_verify.verdict.first_ds`. None when that isn't
    #: known, empty when it's known that there are none yet.
    candidates: tuple[str, ...] | None
    #: Why there are none.
    blockers: tuple[ProviderBlocker, ...] = ()


def _rdata(provider, rdtype, value):
    # core has read it too, but accepts more
    text = value.to_rdata_text()
    try:
        return dns.rdata.from_text(dns.rdataclass.IN, rdtype, text)
    except (dns.exception.DNSException, ValueError) as e:
        raise InvalidRecordError(provider, rdtype, text, e) from e


def _key(provider, key):
    dnskey = key['dnskey']
    return ProviderKey(
        provider=provider,
        key_tag=key['key_tag'],
        algorithm=int(key['algorithm']),
        state=key['state'],
        dnskey=(
            None
            if dnskey is None
            else _rdata(provider, dns.rdatatype.DNSKEY, dnskey)
        ),
        ds=tuple(_rdata(provider, dns.rdatatype.DS, ds) for ds in key['ds']),
    )


def _best_ds(key):
    # SHA-256, or what there is when the provider only has others
    for digest_type in (_SHA256, _SHA384):
        found = [ds for ds in key.ds if ds.digest_type == digest_type]
        if found:
            return found
    return key.ds


def _candidates(keys):
    # A key that's published but not used for signing is for a rollover, its DS
    # record isn't one to begin with. Providers can share a key, it isn't one
    # either when any of them has it as anything but in use. When it can't be
    # told apart from one like that it's left out too.
    others = {(k.key_tag, k.algorithm) for k in keys if k.state not in _IN_USE}
    return tuple(
        dict.fromkeys(
            ds.to_text()
            for key in keys
            if (key.key_tag, key.algorithm) not in others
            for ds in _best_ds(key)
        )
    )


def _state_blocker(state):
    # what's in the way going by a provider's state, None when nothing is
    if BaseProvider.dnssec_ds_blocker(state) is None:
        return None
    if state['signing'] is None:
        return SIGNING_UNKNOWN
    if not state['signing']:
        return NOT_SIGNING
    if state['in_progress']:
        return IN_PROGRESS
    if state['ds_withdrawal_requested']:
        return WITHDRAWING
    return NOT_READY


def provider_keys(details):
    '''
    Work out what the providers that sign a zone say about its keys.

    :param details: The zone's entry in what
                    :meth:`octodns.manager.Manager.dnssec_details` returns.
    :type details: dict

    :return: None when no provider of the zone can sign it with octoDNS.
    :rtype: ProviderKeys or None

    :raises InvalidRecordError: When a key's record can't be read.
    '''
    if not details['targets']:
        return None
    keys = []
    unknown = []
    # one provider that isn't ready is enough, resolvers can get answers from
    # the nameservers of any of them
    blockers = []
    if len(details['targets']) > 1:
        # going by what core does with them, whether or not all of them sign
        first, *others = details['targets']
        blockers.append(
            ProviderBlocker(SEVERAL_SIGNERS, first, others=tuple(others))
        )
    without_ds = []
    for provider, target in details['targets'].items():
        state = target['state']
        error = target['error']
        if error is not None:
            unknown.append(ProviderDetail(provider, error))
            blockers.append(ProviderBlocker(PROVIDER_FAILED, provider, error))
            continue
        found = [_key(provider, key) for key in target['keys']]
        keys += found
        if not found and state['signing'] is not False:
            unknown.append(ProviderDetail(provider))
        reason = _state_blocker(state)
        if reason is not None:
            blockers.append(ProviderBlocker(reason, provider))
        elif found:
            has_ds = any(key.ds for key in found)
            without_ds.append(
                ProviderBlocker(
                    KEYS_NOT_IN_USE if has_ds else KEYS_WITHOUT_DS, provider
                )
            )
    candidates = () if blockers else _candidates(keys)
    if not candidates and not blockers:
        blockers = without_ds
    return ProviderKeys(
        keys=tuple(keys),
        unknown=tuple(unknown),
        candidates=candidates if candidates or blockers else None,
        blockers=tuple(blockers),
    )


def check_dnskey_provider(facts, provider):
    '''
    ``dnskey-provider``, whether the nameservers serve the keys that the
    providers report: :data:`~octodns_dnssec_verify.checks.SAME`,
    :data:`~octodns_dnssec_verify.checks.DIFFERENT` with those that only one
    side has, :data:`CANT_COMPARE` with those that it isn't known of when that's
    all there is, :data:`~octodns_dnssec_verify.checks.CANT_TELL` when a provider's
    couldn't be looked up, or :data:`KEYS_NOT_REPORTED`. None when there are no
    keys to compare or no server answered with its own. It's never a problem,
    that's up to what validators see.

    Some providers only report the keys that DS records are for. When one of
    them has no other kind of key, served ones that are aren't taken for
    different.

    :param facts: How validators see the zone.
    :type facts: ~octodns_dnssec_verify.validate.ZoneFacts
    :param provider: What the providers report.
    :type provider: ProviderKeys

    :rtype: ~octodns_dnssec_verify.checks.Finding or None
    '''
    servers = [s for s in facts.servers if s.observation.dnskey is not None]
    if not servers:
        return None
    if provider.unknown:
        if any(detail.error is not None for detail in provider.unknown):
            status, code = SKIPPED, CANT_TELL
        else:
            status, code = INFO, KEYS_NOT_REPORTED
        return Finding('dnskey-provider', status, code, provider.unknown)
    if not provider.keys:
        # it isn't signing, whether something else does is another check's
        return None
    zone_name = dns.name.from_text(facts.observation.zone_name)
    # The ones that it only has a DS record of have it for that. A key can be
    # any provider's, so all of them have to report the others.
    has_others = {key.provider for key in provider.keys} == {
        key.provider
        for key in provider.keys
        if key.dnskey is not None and not key.dnskey.flags & _SEP_FLAG
    }
    details = []
    for server in servers:
        served = set()
        for key in provider.keys:
            compared = {k: key.is_key(zone_name, k) for k in server.keys}
            # one that may be it isn't one that no provider reports either
            maybe = {k for k, is_key in compared.items() if is_key is None}
            found = {k for k, is_key in compared.items() if is_key}
            served |= found | maybe
            if maybe or not found and key.expected:
                details.append(
                    ProviderKeyDetail(
                        server,
                        key.key_tag,
                        key.algorithm,
                        UNKNOWN_DIGEST_TYPE if maybe else NOT_SERVED,
                        key.provider,
                    )
                )
        details += [
            ProviderKeyDetail(
                server, key.key_tag, int(key.algorithm), NOT_REPORTED
            )
            for key in server.keys
            if key not in served and (has_others or key.flags & _SEP_FLAG)
        ]
    if details and all(d.reason == UNKNOWN_DIGEST_TYPE for d in details):
        return Finding('dnskey-provider', SKIPPED, CANT_COMPARE, tuple(details))
    if details:
        return Finding('dnskey-provider', WARNING, DIFFERENT, tuple(details))
    return Finding('dnskey-provider', PASSED, SAME)


def add_provider(evaluation, provider):
    '''
    Add what :func:`check_dnskey_provider` finds, and why the providers have no
    candidates for a first DS record, to what's known of a zone. The
    verdict stays what it is, that's about what the nameservers and the parent
    have.

    :param evaluation: What's known, see
                       :func:`~octodns_dnssec_verify.verdict.evaluate`.
    :type evaluation: ~octodns_dnssec_verify.verdict.Evaluation
    :param provider: What the providers report, None when there's nothing.
    :type provider: ProviderKeys or None

    :rtype: ~octodns_dnssec_verify.verdict.Evaluation
    '''
    if provider is None:
        return evaluation
    first_ds = evaluation.first_ds
    if first_ds is not None and provider.blockers:
        # these say why there are no candidates
        first_ds = replace(
            first_ds,
            blockers=(
                *(b for b in first_ds.blockers if b.reason != NO_CANDIDATES),
                *provider.blockers,
            ),
        )
        evaluation = replace(evaluation, first_ds=first_ds)
    found = check_dnskey_provider(evaluation.facts, provider)
    if not found:
        return evaluation
    findings = sorted(
        (*evaluation.findings, found),
        key=lambda finding: STATUSES.index(finding.status),
    )
    return replace(evaluation, findings=tuple(findings))
