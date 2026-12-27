#
#
#

from dataclasses import replace
from importlib.util import find_spec
from unittest import SkipTest, TestCase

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
from test_octodns_dnssec_verify_verdict import failed, look_up, unsigned

from octodns.provider.base import BaseProvider
from octodns.zone import Zone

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
from octodns_dnssec_verify.provider import (
    KEYS_NOT_REPORTED,
    NOT_REPORTED,
    NOT_SERVED,
    add_provider,
    check_dnskey_provider,
    provider_keys,
)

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


def text(key):
    return key[1].to_text()


class TestProviderKeys(TestCase):
    def assert_candidates(self, expected, *targets):
        self.assertEqual(expected, keys_of(*targets).candidates)

    def test_none(self):
        self.assertIsNone(provider_keys({'targets': {}}))

    def test_candidates(self):
        self.assert_candidates((KSK_DS,), target(KSK, ZSK))
        # no more is known of it
        self.assert_candidates((KSK_DS,), target({'dnskey': KSK_TEXT}))
        # each provider's, the same one once
        key = make_key()
        other = {'dnskey': text(key), 'state': 'active'}
        self.assert_candidates(
            (KSK_DS, ds_for(ZONE, key)), target(KSK), target(KSK, other)
        )

    def test_states(self):
        key = make_key()
        ds = ds_for(ZONE, key)
        for state, expected in (
            ('active', {KSK_DS, ds}),
            (None, {KSK_DS, ds}),
            # a standby key would only be in the way
            ('published', {KSK_DS}),
            ('retired', {KSK_DS}),
            ('unpublished', {KSK_DS}),
        ):
            found = keys_of(target(KSK, {'dnskey': text(key), 'state': state}))
            self.assertEqual(expected, {*found.candidates}, state)
        # it's all there is
        self.assert_candidates((KSK_DS,), target({**KSK, 'state': 'published'}))
        self.assert_candidates((), target({**KSK, 'state': 'retired'}))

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
        for state in (
            {'signing': False},
            {'signing': None},
            {'in_progress': True},
            {'ds_withdrawal_requested': True},
        ):
            self.assert_candidates((), target(KSK, **state))
        # there will be keys once it signs the zone
        self.assert_candidates((), target(signing=False))

    def test_unknown(self):
        # which keys there are isn't known, so neither is that there are none
        for unknown in (target(), target(signing=None), target(error='nope')):
            self.assert_candidates(None, unknown)
            self.assert_candidates(None, unknown, target(signing=False))
            # it's another matter with one from somewhere else
            self.assert_candidates((KSK_DS,), unknown, target(KSK))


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
            ((server(), unknown), 'answered the query for its keys, the keys'),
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

    def explained(self, *targets):
        (ret,) = (
            finding
            for finding in explain(
                add_provider(look_up(), keys_of(*targets))
            ).findings
            if finding.check == 'dnskey-provider'
        )
        return ret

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
                f'{both}: the key with key tag {tag} isn\'t served, but signer '
                'reports it.',
                f'{both}: the key with key tag {ZSK_TAG} is served, but your '
                'DNS provider doesn\'t report it.',
            ),
            self.explained(target(KSK, more)).details,
        )
        # what a provider's API says could be anything
        self.assertEqual(
            (
                'signer didn\'t report any keys for the zone.',
                'Looking up the keys at other failed (no \\027way {x}).',
            ),
            self.explained(target(), target(error='no\n\x1bway {x}.')).details,
        )
