#
#
#

from dataclasses import replace
from functools import lru_cache
from importlib.util import find_spec
from itertools import product
from unittest import SkipTest, TestCase
from unittest.mock import patch

import dns.exception

# this imports dns.dnssec too, without the warnings that it gives
from helpers import KSK_TEXT, ZSK_TEXT, ds_for, make_key

if find_spec('octodns.dnssec') is None:
    # script/coverage still fails without it, nothing here can go unnoticed
    raise SkipTest('needs a version of octoDNS with octodns.dnssec')

from observations import (
    ADDR2,
    KSK_DS,
    KSK_TAG,
    NS2,
    ZONE,
    ZSK_TAG,
    server,
    signed_server,
)
from signers import DnssecProvider
from test_octodns_dnssec_verify_verdict import PARENT, failed, look_up, unsigned

from octodns.provider.base import BaseProvider
from octodns.zone import Zone

from octodns_dnssec_verify import provider as provider_module
from octodns_dnssec_verify import validate
from octodns_dnssec_verify.checks import (
    CANT_TELL,
    DIFFERENT,
    INFO,
    PASSED,
    SAME,
    SKIPPED,
    STATUSES,
    WARNING,
)
from octodns_dnssec_verify.explain import explain
from octodns_dnssec_verify.lookup import Delegation, NotDelegatedError
from octodns_dnssec_verify.provider import (
    CANT_COMPARE,
    IN_PROGRESS,
    KEYS_NOT_IN_USE,
    KEYS_NOT_REPORTED,
    KEYS_WITHOUT_DS,
    NOT_READY,
    NOT_REPORTED,
    NOT_SERVED,
    NOT_SIGNING,
    PROVIDER_FAILED,
    SEVERAL_SIGNERS,
    SIGNING_UNKNOWN,
    WITHDRAWING,
    ProviderBlocker,
    add_provider,
    check_dnskey_provider,
    provider_keys,
)
from octodns_dnssec_verify.validate import UNKNOWN_DIGEST_TYPE
from octodns_dnssec_verify.verdict import INCOMPLETE, NO_CANDIDATES

KSK = {'dnskey': KSK_TEXT, 'state': 'active'}
ZSK = {'dnskey': ZSK_TEXT, 'state': 'active'}
KSK_SHA384 = f'{KSK_TAG} 13 4 {"ab" * 48}'
KSK_SHA1 = f'{KSK_TAG} 13 1 {"ab" * 20}'


def target(*keys, error=None, **state):
    # what core makes of what a provider reports
    if error is not None:
        return {'state': None, 'keys': [], 'error': error}
    found = DnssecProvider('signer', keys={ZONE: list(keys)}).dnssec_keys(
        Zone(ZONE, [])
    )
    return {
        'state': {
            'signing': True,
            **BaseProvider.DNSSEC_STATE_DEFAULTS,
            **state,
        },
        'keys': found,
        'error': None,
    }


def keys_of(*targets):
    names = ('signer', 'other')
    return provider_keys({'targets': dict(zip(names, targets))})


#: In the way whenever there are two.
SEVERAL = SEVERAL_SIGNERS, 'signer'


def text(key):
    return key[1].to_text()


@lru_cache
def look_up_first_ds(candidates):
    return look_up(parent_ds=(), candidates=candidates)


class TestProviderKeys(TestCase):
    def assert_candidates(self, expected, *targets):
        self.assertEqual(expected, keys_of(*targets).candidates)

    def assert_blocked(self, expected, *targets):
        found = keys_of(*targets)
        self.assertEqual((), found.candidates)
        self.assertEqual(
            expected, [(b.reason, b.provider) for b in found.blockers]
        )

    def test_none(self):
        self.assertIsNone(provider_keys({'targets': {}}))

    def test_candidates(self):
        self.assert_candidates((KSK_DS,), target(KSK, ZSK))
        # no more is known of it
        self.assert_candidates((KSK_DS,), target({'dnskey': KSK_TEXT}))
        # all of them, the same one once
        key = make_key()
        other = {'dnskey': text(key), 'state': 'active'}
        self.assertEqual(
            sorted((KSK_DS, ds_for(ZONE, key))),
            sorted(keys_of(target(KSK, other, KSK)).candidates),
        )
        # one with the same key tag and another algorithm is another key
        self.assert_candidates(
            (KSK_DS,),
            target(
                KSK, {'ds': [KSK_DS.replace(' 13 ', ' 8 ')], 'state': 'retired'}
            ),
        )

    def test_several_signers(self):
        # like core's records, that has none for them however good they are
        for second in (target(KSK), target(signing=False), target()):
            found = keys_of(target(KSK), second)
            self.assertEqual((), found.candidates)
            self.assertEqual(
                ProviderBlocker(SEVERAL_SIGNERS, 'signer', others=('other',)),
                found.blockers[0],
            )
        evaluation = look_up(parent_ds=(), candidates=())
        found = add_provider(evaluation, keys_of(target(KSK), target(KSK)))
        self.assertFalse(found.first_ds.go)
        self.assertEqual(
            (
                'More than one DNS provider can sign the zone ("signer", '
                '"other"). '
                'octoDNS doesn\'t coordinate keys between providers, so it '
                'gives no DS record for that.',
            ),
            explain(found).first_ds.details,
        )
        self.assertEqual((SEVERAL_SIGNERS,), explain(found).first_ds.reasons)
        # none can pass for two
        odd = provider_keys(
            {'targets': {'a, b': target(KSK), 'c", "d\\\x1b': target(KSK)}}
        )
        self.assertIn(
            '("a, b", "c\\", \\"d\\\\\\027")',
            explain(add_provider(evaluation, odd)).first_ds.details[0],
        )
        # the rest is checked all the same
        self.assertIn('dnskey-provider', {f.check for f in found.findings})

    def test_states(self):
        key = make_key()
        ds = ds_for(ZONE, key)
        for state, expected in (
            ('active', {KSK_DS, ds}),
            (None, {KSK_DS, ds}),
            # it's for a rollover
            ('published', {KSK_DS}),
            ('retired', {KSK_DS}),
            ('unpublished', {KSK_DS}),
        ):
            found = keys_of(target(KSK, {'dnskey': text(key), 'state': state}))
            self.assertEqual(expected, {*found.candidates}, state)
        for state in ('published', 'retired', 'unpublished'):
            # also when it's all there is
            odd = target({**KSK, 'state': state})
            self.assert_blocked([(KEYS_NOT_IN_USE, 'signer')], odd)
            # or it's in use as well, known by its DS record is enough
            for same in (KSK, {'ds': [KSK_DS], 'state': 'active'}):
                self.assert_blocked(
                    [(KEYS_NOT_IN_USE, 'signer')],
                    target(same, {**KSK, 'state': state}),
                )
        # it's still one that's meant to be served
        found = check_dnskey_provider(
            look_up(server()).facts,
            keys_of(target(KSK, {'dnskey': text(key), 'state': 'published'})),
        )
        self.assertEqual([NOT_SERVED], [d.reason for d in found.details])

    def test_only_ds(self):
        for ds, expected in (
            ([KSK_SHA1, KSK_DS, KSK_SHA384], (KSK_DS,)),
            ([KSK_SHA1, KSK_SHA384], (KSK_SHA384,)),
            # what's wrong with it is told by what it's a candidate for
            ([KSK_SHA1], (KSK_SHA1,)),
        ):
            self.assert_candidates(expected, target({'ds': ds}))

    def test_not_ready(self):
        # the zone is about to change
        for state, reason in (
            ({'signing': False}, NOT_SIGNING),
            ({'signing': None}, SIGNING_UNKNOWN),
            ({'in_progress': True}, IN_PROGRESS),
            ({'ds_withdrawal_requested': True}, WITHDRAWING),
        ):
            self.assert_blocked([(reason, 'signer')], target(KSK, **state))
            # another one with the same key or another one doesn't make up
            # for it
            for key in (KSK, {'dnskey': text(make_key())}):
                self.assert_blocked(
                    [SEVERAL, (reason, 'signer')],
                    target(KSK, **state),
                    target(key),
                )
                self.assert_blocked(
                    [SEVERAL, (reason, 'other')],
                    target(key),
                    target(KSK, **state),
                )
        # there will be keys once it signs the zone
        self.assert_blocked([(NOT_SIGNING, 'signer')], target(signing=False))
        # whatever else core comes up with
        with patch.object(
            BaseProvider, 'dnssec_ds_blocker', staticmethod(lambda _: 'odd')
        ):
            self.assert_blocked([(NOT_READY, 'signer')], target(KSK))

    def test_without_ds(self):
        # core has no DS record for one of these: without the SEP flag, one
        # that's revoked and one that isn't for zones, both with it
        for key in (
            ZSK,
            {**KSK, 'dnskey': KSK_TEXT.replace('257', '385', 1)},
            {**KSK, 'dnskey': KSK_TEXT.replace('257', '1', 1)},
        ):
            self.assert_blocked([(KEYS_WITHOUT_DS, 'signer')], target(key))
            evaluation = look_up(parent_ds=(), candidates=())
            told, *_ = explain(
                add_provider(evaluation, keys_of(target(key)))
            ).first_ds.details
            self.assertEqual(
                'Your DNS provider "signer" reports no key that octoDNS has a '
                'DS record for.',
                told,
            )

    def test_unknown(self):
        # it doesn't say which keys there are, that's all there is to go by
        self.assert_candidates(None, target())
        self.assertEqual((), keys_of(target()).blockers)
        # nor when nothing's known of it, that's in the way
        self.assert_blocked([(PROVIDER_FAILED, 'signer')], target(error='no'))
        self.assert_blocked(
            [SEVERAL, (PROVIDER_FAILED, 'signer')],
            target(error='no'),
            target(KSK),
        )
        self.assert_blocked(
            [SEVERAL, (SIGNING_UNKNOWN, 'signer')],
            target(signing=None),
            target(KSK),
        )

    def test_any_of_several(self):
        # every combination of up to three providers: with one that isn't ready
        # there's never a go, and it's told why
        retired = {**KSK, 'state': 'retired'}
        fine = {'ready': target(KSK, ZSK), 'by-ds': target({'ds': [KSK_DS]})}
        silent = {'silent': target(), 'no-sep': target(ZSK)}
        # going by its state
        not_ready = {
            'error': target(error='nope'),
            'unsigned': target(signing=False),
            'unknown': target(KSK, signing=None),
            'changing': target(KSK, in_progress=True),
            'stopping': target(KSK, ds_withdrawal_requested=True),
        }
        bad = {
            **not_ready,
            'retired': target(retired, ZSK),
            'unpublished': target({**KSK, 'state': 'unpublished'}),
            'standby': target({**KSK, 'state': 'published'}),
        }
        kinds = {**fine, **silent, **bad}
        for n in (1, 2, 3):
            for names in product(kinds, repeat=n):
                provider = provider_keys(
                    {
                        'targets': {
                            f'{i}-{name}': kinds[name]
                            for i, name in enumerate(names)
                        }
                    }
                )
                evaluation = add_provider(
                    look_up_first_ds(provider.candidates), provider
                )
                first_ds = evaluation.first_ds
                ready = n == 1 and names[0] in fine
                ids = [f'{i}-{name}' for i, name in enumerate(names)]
                quoted = [f'"{id}"' for id in ids]
                if provider.candidates is None:
                    self.assertEqual(('silent',), names)
                    self.assertIsNone(first_ds)
                    continue
                self.assertEqual(ready, first_ds.go, names)
                if not ready:
                    told = explain(evaluation).first_ds.details
                    self.assertEqual(
                        n > 1,
                        f'can sign the zone ({", ".join(quoted)})' in told[0],
                    )
                    # each one that isn't ready
                    for id, name in zip(ids, names):
                        if name in not_ready or n == 1:
                            self.assertTrue(
                                any(f'provider "{id}" ' in t for t in told),
                                (id, told),
                            )


class TestCheck(TestCase):
    def check(self, evaluation, *targets):
        return check_dnskey_provider(evaluation.facts, keys_of(*targets))

    def assert_finding(self, status, code, details, found):
        self.assertEqual('dnskey-provider', found.check)
        self.assertEqual((status, code), (found.status, found.code))
        self.assertEqual(
            details,
            [
                (d.server.observation.name, d.key_tag, d.reason, d.provider)
                for d in found.details
            ],
        )

    def test_same(self):
        both = look_up()
        for keys in (
            (KSK, ZSK),
            # it's known by its DS record
            ({'ds': [KSK_DS]}, ZSK),
            # it doesn't report any of the others
            (KSK,),
            ({'ds': [KSK_DS]},),
            # these may be served or not
            (KSK, {**ZSK, 'state': 'retired'}),
            (KSK, ZSK, {'dnskey': text(make_key()), 'state': 'retired'}),
            (KSK, ZSK, {'dnskey': text(make_key()), 'state': 'unpublished'}),
        ):
            self.assert_finding(
                PASSED, SAME, [], self.check(both, target(*keys))
            )
        # each has one of them
        found = self.check(both, target(KSK), target(ZSK))
        self.assert_finding(PASSED, SAME, [], found)

    def test_not_answered(self):
        # one that didn't answer which keys it has isn't one that has none,
        # also when it's known that it isn't signed
        unknown = server(soa_rrsigs=(), dnskey=None, status='no-answer')
        self.assertIs(False, look_up(unknown).facts.servers[0].signed)
        self.assertIsNone(self.check(look_up(unknown), target(KSK, ZSK)))
        for servers, expected in (
            (
                (server(), unknown),
                'answered the query for the zone\'s keys, the keys',
            ),
            ((server(), server()), 'On every nameserver, the keys'),
        ):
            evaluation = add_provider(
                look_up(*servers), keys_of(target(KSK, ZSK))
            )
            (found,) = (
                f for f in evaluation.findings if f.check == 'dnskey-provider'
            )
            self.assert_finding(PASSED, SAME, [], found)
            (found,) = (
                f
                for f in explain(evaluation).findings
                if f.check == 'dnskey-provider'
            )
            self.assertIn(expected, found.summary)

    def test_names(self):
        # the config has them, they're escaped all the same
        key = {'dnskey': text(make_key()), 'state': 'active'}
        for found in (target(KSK, key), target(), target(error='nope')):
            evaluation = add_provider(
                look_up(), provider_keys({'targets': {'a\x1b[31m': found}})
            )
            told = [
                line
                for f in explain(evaluation).findings
                if f.check == 'dnskey-provider'
                for line in f.details
            ]
            self.assertTrue(any('a\\027[31m' in line for line in told), told)

    def test_different(self):
        ns1 = server().name
        zsk = make_key(flags=256)
        more = {'dnskey': text(zsk), 'state': 'published'}
        tag = keys_of(target(more)).keys[0].key_tag
        # on both of them
        self.assert_finding(
            WARNING,
            DIFFERENT,
            [(ns, tag, NOT_SERVED, 'signer') for ns in (ns1, NS2)],
            self.check(look_up(), target(KSK, ZSK, more)),
        )
        # another key signing key
        ksk = make_key()
        found = self.check(
            look_up(
                server(),
                signed_server((ksk,), (ksk,), (ksk,), name=NS2, address=ADDR2),
            ),
            target(KSK),
        )
        tag = keys_of(target({'dnskey': text(ksk)})).keys[0].key_tag
        self.assert_finding(
            WARNING,
            DIFFERENT,
            [
                (NS2, KSK_TAG, NOT_SERVED, 'signer'),
                (NS2, tag, NOT_REPORTED, None),
            ],
            found,
        )
        # others count too when some of them are reported
        found = self.check(look_up(server()), target(KSK, more))
        self.assertIn(
            (ZSK_TAG, NOT_REPORTED),
            {(d.key_tag, d.reason) for d in found.details},
        )
        # one that isn't signed has none
        found = self.check(look_up(unsigned(), parent_ds=()), target(KSK, ZSK))
        self.assertEqual({NOT_SERVED}, {d.reason for d in found.details})
        self.assertEqual(2, len(found.details))

    def test_cant_compare(self):
        # a digest that can't be computed is neither right nor wrong
        self.assertEqual(set(validate._DIGESTS), provider_module._COMPUTED)
        gost = f'{KSK_TAG} 13 3 {"ab" * 32}'
        both = [
            (ns, KSK_TAG, UNKNOWN_DIGEST_TYPE, 'signer')
            for ns in (server().name, NS2)
        ]
        for keys in (
            ({'ds': [gost]},),
            ({'ds': [gost]}, ZSK),
            # that it isn't meant to be served doesn't tell whether it is
            ({'ds': [gost], 'state': 'retired'},),
        ):
            self.assert_finding(
                SKIPPED,
                CANT_COMPARE,
                both,
                self.check(look_up(), target(*keys)),
            )
        # one of them is enough to tell
        found = self.check(look_up(), target({'ds': [gost, KSK_DS]}))
        self.assert_finding(PASSED, SAME, [], found)
        found = self.check(
            look_up(server()),
            target({'ds': [gost, f'{KSK_TAG} 13 2 {"ab" * 32}']}),
        )
        self.assertEqual(
            [NOT_SERVED, NOT_REPORTED], [d.reason for d in found.details]
        )
        # and so is that there's no key like it
        found = self.check(
            look_up(server()), target({'ds': [f'1 13 3 {"ab" * 32}']}, KSK, ZSK)
        )
        self.assert_finding(
            WARNING,
            DIFFERENT,
            [(server().name, 1, NOT_SERVED, 'signer')],
            found,
        )
        # others can differ all the same
        more = {'dnskey': text(make_key()), 'state': 'active'}
        found = self.check(look_up(server()), target({'ds': [gost]}, more))
        self.assertEqual((WARNING, DIFFERENT), (found.status, found.code))
        self.assertEqual(
            {UNKNOWN_DIGEST_TYPE, NOT_SERVED}, {d.reason for d in found.details}
        )
        # and it's told that way
        evaluation = add_provider(look_up(), keys_of(target({'ds': [gost]})))
        (found,) = (
            f
            for f in explain(evaluation).findings
            if f.check == 'dnskey-provider'
        )
        self.assertIn('isn\'t known', found.summary)
        (line,) = found.details
        self.assertIn('it isn\'t known whether it\'s the one that', line)
        self.assertNotIn('isn\'t served', line)
        self.assertNotIn('doesn\'t report', line)

    def test_others_per_provider(self):
        # the served ZSK can be of the one that only reports its KSK
        zsk = {'dnskey': text(make_key(flags=256)), 'state': 'retired'}
        key = {'dnskey': text(make_key()), 'state': 'retired'}
        both = target(KSK), target(key, zsk)
        self.assert_finding(PASSED, SAME, [], self.check(look_up(), *both))
        # not when each of them reports some
        found = self.check(
            look_up(server()), target(KSK, zsk), target(key, zsk)
        )
        self.assert_finding(
            WARNING,
            DIFFERENT,
            [(server().name, ZSK_TAG, NOT_REPORTED, None)],
            found,
        )

    def test_unknown(self):
        found = self.check(look_up(), target(), target(KSK, ZSK))
        self.assertEqual((INFO, KEYS_NOT_REPORTED), (found.status, found.code))
        self.assertEqual(
            [('signer', None)], [(d.provider, d.error) for d in found.details]
        )
        found = self.check(look_up(), target(), target(error='nope'))
        self.assertEqual((SKIPPED, CANT_TELL), (found.status, found.code))
        self.assertEqual(
            [('signer', None), ('other', 'nope')],
            [(d.provider, d.error) for d in found.details],
        )

    def test_nothing(self):
        # there's nothing to compare
        self.assertIsNone(self.check(look_up(), target(signing=False)))
        self.assertIsNone(self.check(look_up(failed()), target(KSK)))


class TestAddProvider(TestCase):
    def test_add(self):
        evaluation = look_up()
        self.assertIs(evaluation, add_provider(evaluation, None))
        nothing = keys_of(target(signing=False))
        self.assertIs(evaluation, add_provider(evaluation, nothing))

        # it goes where its status does, and the verdict stays
        more = {'dnskey': text(make_key())}
        found = add_provider(evaluation, keys_of(target(KSK, ZSK, more)))
        statuses = [STATUSES.index(f.status) for f in found.findings]
        self.assertEqual(sorted(statuses), statuses)
        self.assertEqual(
            evaluation.findings,
            tuple(f for f in found.findings if f.check != 'dnskey-provider'),
        )
        self.assertEqual(len(evaluation.findings) + 1, len(found.findings))
        self.assertNotEqual('dnskey-provider', found.findings[-1].check)
        self.assertEqual(
            evaluation, replace(found, findings=evaluation.findings)
        )

    def test_other_blockers(self):
        # what's in the way at the nameservers stays
        evaluation = look_up(
            server(), unsigned(name=NS2), parent_ds=(), candidates=()
        )
        own = [
            b for b in evaluation.first_ds.blockers if b.reason != NO_CANDIDATES
        ]
        self.assertTrue(own)
        provider = keys_of(target(KSK, in_progress=True))
        self.assertEqual(
            (*own, *provider.blockers),
            add_provider(evaluation, provider).first_ds.blockers,
        )

    def test_shared_delegation(self):
        # that the delegation can't be seen isn't all when the provider isn't
        # ready either
        shared = Delegation(PARENT, [server().name], {}, True)
        evaluation = look_up(
            server(), parent_ds=(), candidates=(), delegation=shared
        )
        first_ds = explain(evaluation).first_ds
        self.assertNotIn('sorted out', first_ds.meaning)
        found = keys_of(target(KSK, in_progress=True))
        first_ds = explain(add_provider(evaluation, found)).first_ds
        self.assertIn('sorted out', first_ds.meaning)

    def explained(self, *targets):
        (ret,) = (
            finding
            for finding in explain(
                add_provider(look_up(), keys_of(*targets))
            ).findings
            if finding.check == 'dnskey-provider'
        )
        return ret

    def test_not_delegated(self):
        # what's told and what scripts get is the same
        for delegation_error in (
            NotDelegatedError('nope', PARENT, False),
            dns.exception.DNSException('nope'),
        ):
            evaluation = look_up(
                servers=(),
                parent_ds=(),
                candidates=(KSK_DS,),
                delegation=None,
                delegation_error=delegation_error,
            )
            self.assertIn(
                INCOMPLETE, {b.reason for b in evaluation.first_ds.blockers}
            )
            first_ds = explain(evaluation).first_ds
            self.assertEqual(1, len(first_ds.details), first_ds)
            self.assertEqual(1, len(first_ds.reasons), first_ds)
            self.assertNotIn(INCOMPLETE, first_ds.reasons)

    def test_text(self):
        key = make_key(flags=256)
        more = {'dnskey': text(key)}
        tag = keys_of(target(more)).keys[0].key_tag
        both = (
            'Nameservers ns1.signed.tests. (10.3.0.1) and ns2.signed.tests. '
            '(10.3.0.2)'
        )
        self.assertEqual(
            (
                f'{both}: the key with key tag {tag} isn\'t served, but '
                '"signer" reports it.',
                f'{both}: the key with key tag {ZSK_TAG} is served, but your '
                'DNS provider doesn\'t report it.',
            ),
            self.explained(target(KSK, more)).details,
        )
        # what a provider's API says could be anything
        self.assertEqual(
            (
                '"signer" didn\'t report any keys for the zone.',
                'Looking up the keys at "other" failed (no \\027way {x}).',
            ),
            self.explained(target(), target(error='no\n\x1bway {x}.')).details,
        )
