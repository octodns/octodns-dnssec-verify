#
# What the DNS providers that sign a zone say about its keys: which DS records
# would be its first and whether its nameservers serve those keys. It makes no
# DNS queries, and like checks it has no text for users.
#

from dataclasses import dataclass, replace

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
from .validate import ServerFacts, ds_matches

#: No provider that signs the zone reports its keys. That's nothing out of the
#: ordinary, some never do.
KEYS_NOT_REPORTED = 'keys-not-reported'

# Why a key is in the details.
#: The provider has it in the zone's DNSKEY records, the server doesn't.
NOT_SERVED = 'not-served'
#: The server serves it, no provider reports it.
NOT_REPORTED = 'not-reported'

_SEP_FLAG = 1
_SHA256 = 2
_SHA384 = 4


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

        :return: Whether that's this one.
        :rtype: bool
        '''
        if self.dnskey is not None:
            return self.dnskey == key.rdata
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
    A key that only the provider or only the server has.
    '''

    server: ServerFacts
    key_tag: int
    algorithm: int
    #: :data:`NOT_SERVED` or :data:`NOT_REPORTED`
    reason: str
    #: The one that reports it, None for :data:`NOT_REPORTED`.
    provider: str | None = None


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


def _rdata(rdtype, text):
    return dns.rdata.from_text(dns.rdataclass.IN, rdtype, text)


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
            else _rdata(dns.rdatatype.DNSKEY, dnskey.to_rdata_text())
        ),
        ds=tuple(
            _rdata(dns.rdatatype.DS, ds.to_rdata_text()) for ds in key['ds']
        ),
    )


def _best_ds(key):
    # SHA-256, or what there is when the provider only has others
    for digest_type in (_SHA256, _SHA384):
        found = [ds for ds in key.ds if ds.digest_type == digest_type]
        if found:
            return found
    return key.ds


def _candidates(keys):
    # A key that isn't used for signing yet has to wait. With one that is it
    # would only keep that one's DS record from being ready.
    keys = [key for key in keys if key.expected and key.ds]
    active = [key for key in keys if key.state != DnssecKeyState.PUBLISHED]
    # providers can share a key
    return tuple(
        dict.fromkeys(
            ds.to_text() for key in active or keys for ds in _best_ds(key)
        )
    )


def provider_keys(details):
    '''
    Work out what the providers that sign a zone say about its keys.

    :param details: The zone's entry in what
                    :meth:`octodns.manager.Manager.dnssec_details` returns.
    :type details: dict

    :return: None when no provider of the zone can sign it with octoDNS.
    :rtype: ProviderKeys or None
    '''
    if not details['targets']:
        return None
    keys = []
    ready = []
    unknown = []
    for provider, target in details['targets'].items():
        state = target['state']
        if target['error'] is not None:
            unknown.append(ProviderDetail(provider, target['error']))
            continue
        found = [_key(provider, key) for key in target['keys']]
        keys += found
        if not found and state['signing'] is not False:
            unknown.append(ProviderDetail(provider))
        # not while it's about to stop, or to start, signing the zone
        if BaseProvider.dnssec_ds_blocker(state) is None:
            ready += found
    candidates = _candidates(ready)
    return ProviderKeys(
        keys=tuple(keys),
        unknown=tuple(unknown),
        candidates=None if unknown and not candidates else candidates,
    )


def check_dnskey_provider(facts, provider):
    '''
    ``dnskey-provider``, whether the nameservers serve the keys that the
    providers report: :data:`~octodns_dnssec_verify.checks.SAME`,
    :data:`~octodns_dnssec_verify.checks.DIFFERENT` with those that only one
    side has, :data:`~octodns_dnssec_verify.checks.CANT_TELL` when a provider's
    couldn't be looked up, or :data:`KEYS_NOT_REPORTED`. None when there are no
    keys to compare or no server answered with its own. It's never a problem, that's up to
    what validators see.

    Some providers only report the keys that DS records are for. When none of
    the reported keys is another kind, served ones that are aren't taken for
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
    # the ones that it only has a DS record of have it for that
    has_others = any(
        key.dnskey is not None and not key.dnskey.flags & _SEP_FLAG
        for key in provider.keys
    )
    details = []
    for server in servers:
        served = set()
        for key in provider.keys:
            found = {k for k in server.keys if key.is_key(zone_name, k)}
            served |= found
            if not found and key.expected:
                details.append(
                    ProviderKeyDetail(
                        server,
                        key.key_tag,
                        key.algorithm,
                        NOT_SERVED,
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
    if details:
        return Finding('dnskey-provider', WARNING, DIFFERENT, tuple(details))
    return Finding('dnskey-provider', PASSED, SAME)


def add_provider(evaluation, provider):
    '''
    Add what :func:`check_dnskey_provider` finds to what's known of a zone. The
    verdict stays what it is, that's about what the nameservers and the parent
    have.

    :param evaluation: What's known, see
                       :func:`~octodns_dnssec_verify.verdict.evaluate`.
    :type evaluation: ~octodns_dnssec_verify.verdict.Evaluation
    :param provider: What the providers report, None when there's nothing.
    :type provider: ProviderKeys or None

    :rtype: ~octodns_dnssec_verify.verdict.Evaluation
    '''
    found = provider and check_dnskey_provider(evaluation.facts, provider)
    if not found:
        return evaluation
    findings = sorted(
        (*evaluation.findings, found),
        key=lambda finding: STATUSES.index(finding.status),
    )
    return replace(evaluation, findings=tuple(findings))
