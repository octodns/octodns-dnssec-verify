#
#
#

import struct
import subprocess
import sys
from base64 import b64encode
from dataclasses import FrozenInstanceError
from importlib.util import find_spec
from unittest import SkipTest, TestCase
from unittest.mock import patch

import dns.exception
import dns.name
import dns.rdata
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec

# this imports dns.dnssec too, without the warnings that it gives
from helpers import (
    DNSKEY_RRSIG_KSK,
    DNSKEY_RRSIG_ZSK,
    KSK_TEXT,
    SIGNED_SOA,
    SOA_RRSIG_ZSK,
    ZSK_TEXT,
    colliding_keys,
    ds_for,
    lookalike_keys,
    make_key,
    rrset,
    sign,
)

if find_spec('octodns.dnssec') is None:
    # script/coverage still fails without it, nothing here can go unnoticed
    raise SkipTest('needs a version of octoDNS with octodns.dnssec')

from octodns_dnssec_verify.observe import (
    LAME,
    NO_ANSWER,
    UNREACHABLE,
    Answer,
    ServerObservation,
    ZoneObservation,
)
from octodns_dnssec_verify.validate import (
    BAD_PROTOCOL,
    CHECK_LIMIT,
    DNSKEY_SIGNATURE,
    DS_DIGEST_TYPE,
    DS_UNKNOWN,
    EMPTY_KEY,
    FAILS,
    FORBIDDEN_ALGORITHM,
    INSECURE,
    INVALID,
    MAX_KEYS,
    MAX_SIGNATURES,
    NO_DS,
    NO_KEY,
    NO_MATCHING_KEY,
    NO_USABLE_DS,
    NOT_ANSWERED,
    NOT_CHECKED,
    NOT_ZONE_KEY,
    REVOKED,
    SIGNATURE_UNVERIFIABLE,
    SOA_SIGNATURE,
    SUPERSEDED_DIGEST_TYPE,
    SUPPORTED_ALGORITHMS,
    UNKNOWN,
    UNKNOWN_DIGEST_TYPE,
    UNSIGNED,
    UNSUPPORTED_ALGORITHM,
    UNVERIFIABLE,
    VALID,
    VALIDATES,
    Chain,
    signed_by,
    validate,
)

ZONE = 'signed.tests.'
NS1 = dns.name.from_text('ns1.signed.tests.')
NS2 = dns.name.from_text('ns2.signed.tests.')
ADDR1 = '10.3.0.1'
ADDR2 = '10.3.0.2'

DAY = 24 * 60 * 60
# 2026-01-01 and 2026-01-31, those of the fixed signatures, and in between
INCEPTION = 1767225600
EXPIRATION = INCEPTION + 30 * DAY
NOW = INCEPTION + 10 * DAY

KSK_TAG = 64661
ZSK_TAG = 56390


def fixed(text):
    # a fixed key as make_key returns it, without its private key
    return None, dns.rdata.from_text('IN', 'DNSKEY', text)


KSK_DS = ds_for(ZONE, fixed(KSK_TEXT))
ZSK_DS = ds_for(ZONE, fixed(ZSK_TEXT))
WRONG_SHA256 = f'{KSK_TAG} 13 2 {"ab" * 32}'
WRONG_SHA384 = f'{KSK_TAG} 13 4 {"ab" * 48}'
# a digest type that can't be computed, GOST R 34.11-94
GOST_DS = f'{KSK_TAG} 13 3 {"ab" * 32}'
# a DSA key, algorithm 3, and a signature by it
DSA_TEXT = f'257 3 3 {"A" * 86}=='
DSA = fixed(DSA_TEXT)
DSA_RRSIG = (
    '3 2 3600 20260131000000 20260101000000 '
    f'{dns.dnssec.key_id(DSA[1])} {ZONE} {"A" * 86}=='
)


def answer(rdtype, values, rrsigs):
    return Answer(
        rrset(ZONE, rdtype, *values) if values else None,
        rrset(ZONE, 'RRSIG', *rrsigs) if rrsigs else None,
    )


def server(
    dnskeys=(KSK_TEXT, ZSK_TEXT),
    dnskey_rrsigs=(DNSKEY_RRSIG_KSK, DNSKEY_RRSIG_ZSK),
    soa_rrsigs=(SOA_RRSIG_ZSK,),
    name=NS1,
    address=ADDR1,
    **kwargs,
):
    return ServerObservation(
        **{
            'name': name,
            'address': address,
            'soa': answer('SOA', (SIGNED_SOA,), soa_rrsigs),
            'dnskey': answer('DNSKEY', dnskeys, dnskey_rrsigs),
            'ns': answer('NS', (NS1.to_text(),), ()),
            **kwargs,
        }
    )


def signed_server(served, dnskey_signers, soa_signers, expired=(), **kwargs):
    # one that serves these keys, its DNSKEY and SOA records signed by the
    # given ones, those by the keys in expired with signatures that expired
    # before NOW
    dnskeys = [key[1].to_text() for key in served]

    def signatures(rrset_, signers):
        return [
            (
                sign(rrset_, key, INCEPTION - 30 * DAY, INCEPTION + DAY)
                if any(key is k for k in expired)
                else sign(rrset_, key, INCEPTION, EXPIRATION)
            )
            for key in signers
        ]

    return server(
        dnskeys=dnskeys,
        dnskey_rrsigs=signatures(
            rrset(ZONE, 'DNSKEY', *dnskeys), dnskey_signers
        ),
        soa_rrsigs=signatures(rrset(ZONE, 'SOA', SIGNED_SOA), soa_signers),
        **kwargs,
    )


class ValidateTestCase(TestCase):
    def validate(self, servers, parent_ds, now=NOW, **kwargs):
        if isinstance(servers, ServerObservation):
            servers = (servers,)
        observation = ZoneObservation(ZONE, servers=tuple(servers), **kwargs)
        return validate(observation, parent_ds, now)

    def assert_chains(self, any_digest, strongest_digest, facts):
        # for facts with a single server, each expected as (outcome, reason)
        (server_,) = facts.servers
        self.assertEqual(Chain(*any_digest), server_.any_digest)
        self.assertEqual(Chain(*strongest_digest), server_.strongest_digest)
        self.assertEqual(any_digest[0], facts.any_digest)
        self.assertEqual(strongest_digest[0], facts.strongest_digest)

    def assert_chain(self, expected, facts):
        # the same for both kinds of validators
        self.assert_chains(expected, expected, facts)


class TestImport(TestCase):
    def test_warnings(self):
        # in a new process, here dns.dnssec has been imported already
        subprocess.run(
            (
                sys.executable,
                '-W',
                'error',
                '-c',
                'import octodns_dnssec_verify.validate',
            ),
            check=True,
        )


class TestFacts(ValidateTestCase):
    def test_validates(self):
        observed = server()
        facts = self.validate(observed, [KSK_DS])
        self.assert_chain((VALIDATES,), facts)
        self.assertIs(observed, facts.observation.servers[0])
        self.assertEqual(NOW, facts.now)
        self.assertEqual((), facts.unchecked)
        self.assertTrue(facts.complete)

        (found,) = facts.servers
        self.assertIs(observed, found.observation)
        self.assertIs(True, found.signed)
        keys = {key.key_tag: key for key in found.keys}
        self.assertEqual({KSK_TAG, ZSK_TAG}, set(keys))
        ksk = keys[KSK_TAG]
        self.assertEqual(
            (257, 13, None), (ksk.flags, ksk.algorithm, ksk.problem)
        )
        self.assertEqual(256, keys[ZSK_TAG].flags)

        (signature,) = found.soa_signatures
        self.assertEqual(ZSK_TAG, signature.key_tag)
        self.assertEqual(13, signature.algorithm)
        self.assertEqual(INCEPTION, signature.inception)
        self.assertEqual(EXPIRATION, signature.expiration)
        self.assertTrue(signature.current)
        self.assertEqual(((keys[ZSK_TAG], VALID),), signature.results)
        self.assertEqual(VALID, signature.result)
        self.assertEqual(
            {(KSK_TAG, VALID), (ZSK_TAG, VALID)},
            {(s.key_tag, s.result) for s in found.dnskey_signatures},
        )

        (ds,) = facts.ds
        self.assertEqual(KSK_DS, ds.rdata.to_text())
        self.assertIsNone(ds.problem)
        self.assertTrue(ds.strongest)
        (match,) = ds.matches
        self.assertIs(observed, match.server)
        self.assertEqual(ksk, match.key)

        for thing, field in (
            (facts, 'ds'),
            (found, 'keys'),
            (ksk, 'problem'),
            (signature, 'current'),
            (ds, 'problem'),
            (match, 'key'),
            (found.any_digest, 'outcome'),
        ):
            with self.assertRaises(FrozenInstanceError):
                setattr(thing, field, None)

    def test_name_case(self):
        # the DS digest is of the lower case name, so are the signatures
        facts = validate(
            ZoneObservation('Signed.TESTS.', servers=(server(),)), [KSK_DS], NOW
        )
        self.assert_chain((VALIDATES,), facts)

    def test_ds_text(self):
        # as dnspython wraps long digests, and in upper case
        tag, algorithm, digest_type, digest = KSK_DS.split()
        text = (
            f'{tag} {algorithm} {digest_type} '
            f'{digest[:32].upper()} {digest[32:]}'
        )
        self.assert_chain((VALIDATES,), self.validate(server(), [text]))
        for bad in ('nope', '1 13 2 abcd', f'{KSK_DS}zz'):
            with self.assertRaises(dns.exception.DNSException):
                self.validate(server(), [bad])

    def test_algorithms(self):
        # each one that's taken to be supported can actually be checked
        for algorithm in sorted(SUPPORTED_ALGORITHMS):
            key = make_key(algorithm)
            for digest_type in (1, 2, 4):
                facts = self.validate(
                    signed_server((key,), (key,), (key,)),
                    [ds_for(ZONE, key, digest_type)],
                )
                self.assert_chain((VALIDATES,), facts)


class TestKeys(ValidateTestCase):
    def test_problems(self):
        public_key = KSK_TEXT.split(' ', 3)[3]
        for text, problem in (
            (f'256 3 13 {public_key}', None),
            (f'1 3 13 {public_key}', NOT_ZONE_KEY),
            (f'385 3 13 {public_key}', REVOKED),
            (f'257 2 13 {public_key}', BAD_PROTOCOL),
            ('\\# 4 0101030d', EMPTY_KEY),
            (f'257 3 5 {public_key}', FORBIDDEN_ALGORITHM),
            (f'257 3 7 {public_key}', FORBIDDEN_ALGORITHM),
            # RSA/MD5, whose key tags are different, and an unassigned one
            (f'257 3 1 {public_key}', UNSUPPORTED_ALGORITHM),
            (DSA_TEXT, UNSUPPORTED_ALGORITHM),
            (f'257 3 250 {public_key}', UNSUPPORTED_ALGORITHM),
        ):
            key = fixed(text)
            facts = self.validate(
                server(dnskeys=(text, ZSK_TEXT)), [ds_for(ZONE, key)]
            )
            (found,) = [
                k for k in facts.servers[0].keys if k.key_tag != ZSK_TAG
            ]
            self.assertEqual(problem, found.problem, text)
            # the DS still says that it matches it
            self.assertEqual(
                [found], [match.key for match in facts.ds[0].matches]
            )
            if problem in (NOT_ZONE_KEY, REVOKED, BAD_PROTOCOL, EMPTY_KEY):
                # and it's no use to validators
                self.assert_chain((FAILS, NO_MATCHING_KEY), facts)

    def test_unusable_signers(self):
        # valid signatures by keys that validators don't use aren't any good
        ksk = make_key()
        for signer in (
            make_key(flags=0),
            make_key(flags=384),
            make_key(5, flags=256),
        ):
            facts = self.validate(
                signed_server((ksk, signer), (ksk,), (signer,)),
                [ds_for(ZONE, ksk)],
            )
            (signature,) = facts.servers[0].soa_signatures
            self.assertEqual((), signature.results)
            self.assertEqual(NO_KEY, signature.result)
            self.assert_chain((FAILS, SOA_SIGNATURE), facts)

    def test_malformed(self):
        # public keys that aren't any, by the size or otherwise, and
        # signatures that aren't either
        for algorithm in sorted(SUPPORTED_ALGORITHMS):
            for size in (1, 2, 3, 64, 96, 200):
                for start in ('00', '0000', '01', '03010001', 'ff'):
                    public_key = (start + '5a' * size)[: 2 * size]
                    rdata = f'0101 03{algorithm:02x} {public_key}'
                    key = fixed(f'\\# {4 + size} {rdata}')
                    rrsig = (
                        f'{algorithm} 2 3600 20260131000000 20260101000000 '
                        f'{dns.dnssec.key_id(key[1])} {ZONE} AAAA'
                    )
                    facts = self.validate(
                        server(
                            dnskeys=(key[1].to_text(),),
                            dnskey_rrsigs=(f'DNSKEY {rrsig}',),
                            soa_rrsigs=(f'SOA {rrsig}',),
                        ),
                        [ds_for(ZONE, key)],
                    )
                    self.assert_chain((FAILS, DNSKEY_SIGNATURE), facts)

    def test_struct_error(self):
        # what dnspython before 2.9 gives for a cut off RSA key
        with patch('dns.dnssec.validate_rrsig', side_effect=struct.error('')):
            facts = self.validate(server(), [KSK_DS])
        self.assertEqual(
            {INVALID}, {s.result for s in facts.servers[0].dnskey_signatures}
        )
        self.assert_chain((FAILS, DNSKEY_SIGNATURE), facts)

    def test_ecdsa_length(self):
        # the DS matches a key with something after it and dnspython would
        # use the key without that
        for algorithm in (13, 14):
            private, rdata = make_key(algorithm)
            for extra in (0, 1, 32):
                key = (private, rdata.replace(key=rdata.key + b'\0' * extra))
                facts = self.validate(
                    signed_server((key,), (key,), (key,)), [ds_for(ZONE, key)]
                )
                self.assertEqual(1, len(facts.ds[0].matches))
                self.assertIsNone(facts.servers[0].keys[0].problem)
                self.assert_chain(
                    (FAILS, DNSKEY_SIGNATURE) if extra else (VALIDATES,), facts
                )


class TestSignatures(ValidateTestCase):
    def test_validity(self):
        for now, current in (
            (INCEPTION - 1, False),
            (INCEPTION, True),
            (EXPIRATION, True),
            (EXPIRATION + 0.5, False),
        ):
            facts = self.validate(server(), [KSK_DS], now=now)
            (found,) = facts.servers
            for signature in found.dnskey_signatures + found.soa_signatures:
                self.assertEqual(current, signature.current)
                # that's separate from whether it checks out
                self.assertEqual(VALID, signature.result)
            self.assert_chain(
                (VALIDATES,) if current else (FAILS, DNSKEY_SIGNATURE), facts
            )

    def test_serial_time(self):
        # inception and expiration are serial numbers, 2^31 seconds apart they
        # have no order
        key = make_key()
        dnskeys = (key[1].to_text(),)

        def signed(period):
            return server(
                dnskeys=dnskeys,
                dnskey_rrsigs=(
                    sign(
                        rrset(ZONE, 'DNSKEY', *dnskeys),
                        key,
                        INCEPTION,
                        INCEPTION + period,
                    ),
                ),
                soa_rrsigs=(
                    sign(
                        rrset(ZONE, 'SOA', SIGNED_SOA),
                        key,
                        INCEPTION,
                        INCEPTION + period,
                    ),
                ),
            )

        for period, current in (
            (2**31 - 1, True),
            (2**31, False),
            (2**31 + 99, False),
            (2**32 - 1 - INCEPTION, False),
        ):
            facts = self.validate(signed(period), [ds_for(ZONE, key)])
            self.assertEqual(
                current, facts.servers[0].dnskey_signatures[0].current
            )
            self.assert_chain(
                (VALIDATES,) if current else (FAILS, DNSKEY_SIGNATURE), facts
            )

    def test_wildcard_labels(self):
        # signatures that are good for *.tests. and *., which these names
        # would come from by their labels field. Made by hand, as not every
        # dnspython version can sign for a wildcard. An Ed25519 signature is
        # just over the data.
        key = make_key(15)
        dnskeys = (key[1].to_text(),)

        def signature(labels, owner, rdtype, value):
            rrset_ = rrset(ZONE, rdtype, value)
            rrsig = dns.rdata.from_text(
                'IN', 'RRSIG', sign(rrset_, key, INCEPTION, EXPIRATION)
            ).replace(labels=labels)
            rdata = rrset_[0].to_digestable()
            # RFC 4034 section 3.1.8.1
            data = (
                rrsig.replace(signature=b'').to_digestable()
                + dns.name.from_text(owner).to_wire()
                + struct.pack('!HHIH', rrset_.rdtype, 1, 3600, len(rdata))
                + rdata
            )
            return rrsig.replace(signature=key[0].sign(data)).to_text()

        for labels, owner in ((2, ZONE), (1, '*.tests.'), (0, '*.')):
            facts = self.validate(
                server(
                    dnskeys=dnskeys,
                    dnskey_rrsigs=(
                        signature(labels, owner, 'DNSKEY', *dnskeys),
                    ),
                    soa_rrsigs=(signature(labels, owner, 'SOA', SIGNED_SOA),),
                ),
                [ds_for(ZONE, key)],
            )
            self.assert_chain(
                (VALIDATES,) if labels == 2 else (FAILS, DNSKEY_SIGNATURE),
                facts,
            )

    def test_invalid(self):
        extra = make_key()[1].to_text()
        for kwargs in (
            # one over other keys
            {'dnskeys': (KSK_TEXT, ZSK_TEXT, extra)},
            # its period changed, the second one ends before it starts
            {'dnskey_rrsigs': (DNSKEY_RRSIG_KSK.replace('0131', '0201'),)},
            {
                'dnskey_rrsigs': (
                    DNSKEY_RRSIG_KSK.replace('20260131', '20251231'),
                )
            },
            # another zone's, it's not by this one's keys
            {'dnskey_rrsigs': (DNSKEY_RRSIG_KSK.replace(ZONE, 'tests.'),)},
        ):
            facts = self.validate(server(**kwargs), [KSK_DS])
            self.assertEqual(
                {INVALID},
                {s.result for s in facts.servers[0].dnskey_signatures},
            )
            self.assert_chain((FAILS, DNSKEY_SIGNATURE), facts)

    def test_leftover(self):
        # one that's expired next to a good one does no harm
        ksk, zsk = make_key(), make_key(flags=256)
        good = signed_server((ksk, zsk), (ksk,), (zsk,))
        old = signed_server((ksk, zsk), (ksk,), (zsk,), expired=(ksk, zsk))

        def both(field):
            return [
                rdata.to_text()
                for observed in (old, good)
                for rdata in getattr(observed, field).rrsig
            ]

        facts = self.validate(
            server(
                dnskeys=[ksk[1].to_text(), zsk[1].to_text()],
                dnskey_rrsigs=both('dnskey'),
                soa_rrsigs=both('soa'),
            ),
            [ds_for(ZONE, ksk)],
        )
        self.assertEqual(
            {(VALID, True), (VALID, False)},
            {(s.result, s.current) for s in facts.servers[0].soa_signatures},
        )
        self.assert_chain((VALIDATES,), facts)

    def test_valid_and_current(self):
        # the SOA's algorithm 13 signature is valid but expired and its
        # algorithm 3 one is current but can't be checked, neither is both
        ksk, zsk = make_key(), make_key(flags=256)
        observed = signed_server(
            (ksk, zsk, DSA), (ksk,), (zsk,), expired=(zsk,)
        )
        expired = observed.soa.rrsig[0].to_text()
        facts = self.validate(
            server(
                dnskeys=[k[1].to_text() for k in (ksk, zsk, DSA)],
                dnskey_rrsigs=[r.to_text() for r in observed.dnskey.rrsig],
                soa_rrsigs=(expired, f'SOA {DSA_RRSIG}'),
            ),
            [ds_for(ZONE, ksk)],
        )
        self.assertEqual(
            {(13, VALID, False), (3, NO_KEY, True)},
            {
                (s.algorithm, s.result, s.current)
                for s in facts.servers[0].soa_signatures
            },
        )
        self.assert_chain((FAILS, SOA_SIGNATURE), facts)

    def test_expired_and_unverifiable(self):
        # the same with one by a key that would count but can't be checked
        # here, it's the one that's current that decides
        ksk, z1, z2 = make_key(), make_key(flags=256), make_key(flags=256)
        for expired, expected in (
            ((z1,), (UNKNOWN, SIGNATURE_UNVERIFIABLE)),
            ((z2,), (VALIDATES,)),
            ((z1, z2), (FAILS, SOA_SIGNATURE)),
        ):
            with self.unverifiable(z2):
                facts = self.validate(
                    signed_server(
                        (ksk, z1, z2), (ksk,), (z1, z2), expired=expired
                    ),
                    [ds_for(ZONE, ksk)],
                )
            self.assert_chain(expected, facts)

    def unverifiable(self, *keys, error=dns.dnssec.UnsupportedAlgorithm):
        # stands in for cryptography that can't check signatures by some keys
        real = dns.dnssec.validate_rrsig

        def validate_rrsig(rrset_, rrsig, candidates, **kwargs):
            ((rdata,),) = candidates.values()
            if any(rdata == key[1] for key in keys):
                raise error('not here')
            return real(rrset_, rrsig, candidates, **kwargs)

        return patch('dns.dnssec.validate_rrsig', validate_rrsig)

    def test_unverifiable(self):
        ksk, zsk = make_key(), make_key(flags=256)
        good = signed_server((ksk, zsk), (ksk, zsk), (zsk,))
        ds = [ds_for(ZONE, ksk)]
        for error in (dns.dnssec.UnsupportedAlgorithm, UnsupportedAlgorithm):
            # it's never taken for validating, for either set of records
            for key in (ksk, zsk):
                with self.unverifiable(key, error=error):
                    facts = self.validate(good, ds)
                self.assert_chain((UNKNOWN, SIGNATURE_UNVERIFIABLE), facts)
        (signature,) = facts.servers[0].soa_signatures
        self.assertEqual(UNVERIFIABLE, signature.result)

        # it fails whatever comes of the one that can't be checked
        with self.unverifiable(ksk):
            facts = self.validate(
                signed_server((ksk, zsk), (ksk,), (zsk,), expired=(zsk,)), ds
            )
        self.assert_chain((FAILS, SOA_SIGNATURE), facts)

        # nor does one by a key that the DS doesn't match hide a bad one
        with self.unverifiable(zsk):
            facts = self.validate(
                signed_server((ksk, zsk), (ksk, zsk), (ksk,), expired=(ksk,)),
                ds,
            )
        self.assert_chain((FAILS, DNSKEY_SIGNATURE), facts)

    def test_signed_by(self):
        (found,) = self.validate(server(), []).servers
        keys = {key.key_tag: key for key in found.keys}
        ksk = [keys[KSK_TAG]]
        self.assertEqual(VALID, signed_by(found.dnskey_signatures, ksk))
        self.assertEqual(INVALID, signed_by(found.soa_signatures, ksk))
        self.assertEqual(VALID, signed_by(found.soa_signatures, found.keys))
        self.assertEqual(INVALID, signed_by((), found.keys))

    def test_key_tag_collision(self):
        # the DS matches a, b has the same algorithm and key tag, validators
        # only use a for the DNSKEY records
        a, b = colliding_keys()
        zsk = make_key(flags=256)
        ds = [ds_for(ZONE, a)]
        facts = self.validate(signed_server((a, b, zsk), (b,), (zsk,)), ds)
        (signature,) = facts.servers[0].dnskey_signatures
        # it does check out, with b
        self.assertEqual(VALID, signature.result)
        self.assertEqual(
            {a[1]: INVALID, b[1]: VALID},
            {key.rdata: result for key, result in signature.results},
        )
        self.assert_chain((FAILS, DNSKEY_SIGNATURE), facts)

        facts = self.validate(signed_server((a, b, zsk), (a,), (zsk,)), ds)
        self.assert_chain((VALIDATES,), facts)
        # any key will do for the others
        facts = self.validate(signed_server((a, b), (a,), (b,)), ds)
        self.assert_chain((VALIDATES,), facts)


class TestLimits(ValidateTestCase):
    def setUp(self):
        # always the same key, the order that it and others are tried in
        # depends on it
        private = ec.derive_private_key(50387, ec.SECP256R1())
        self.ksk = (
            private,
            dns.dnssec.make_dnskey(private.public_key(), 13, 257),
        )
        self.zsk = make_key(flags=256)
        self.ds = [ds_for(ZONE, self.ksk)]
        observed = signed_server((self.ksk, self.zsk), (self.ksk,), (self.zsk,))
        self.good = observed.soa.rrsig[0].to_text()
        self.dnskey_rrsig = observed.dnskey.rrsig[0].to_text()

    def bad(self, text, count, expiration='20260131000000'):
        # signatures by the same key, each another one, that don't check out
        fields = text.replace('20260131000000', expiration).split()[:8]
        for i in range(count):
            signature = b64encode(bytes([i + 1]) * 64).decode()
            yield f'{" ".join(fields)} {signature}'

    def server(self, soa_rrsigs, **kwargs):
        return server(
            **{
                'dnskeys': [self.ksk[1].to_text(), self.zsk[1].to_text()],
                'dnskey_rrsigs': (self.dnskey_rrsig,),
                'soa_rrsigs': tuple(soa_rrsigs),
                **kwargs,
            }
        )

    def test_bounded(self):
        # many keys with one key tag and many signatures with it
        keys = lookalike_keys(self.ksk, 60)
        observed = self.server(
            self.bad(self.dnskey_rrsig.replace('DNSKEY', 'SOA'), 60),
            dnskeys=[key.to_text() for key in keys],
            dnskey_rrsigs=tuple(self.bad(self.dnskey_rrsig, 60)),
        )
        with patch(
            'dns.dnssec.validate_rrsig', wraps=dns.dnssec.validate_rrsig
        ) as mock:
            facts = self.validate(observed, [ds_for(ZONE, (None, keys[-1]))])
        # for the DNSKEY and the SOA RRset
        self.assertEqual(2 * MAX_SIGNATURES * MAX_KEYS, mock.call_count)
        (found,) = facts.servers
        self.assertEqual(60, len(found.dnskey_signatures))
        self.assertEqual(
            {NOT_CHECKED}, {s.result for s in found.dnskey_signatures}
        )
        self.assert_chain((UNKNOWN, CHECK_LIMIT), facts)

    def test_signatures(self):
        # the good one is the last that's checked
        rrsigs = [*self.bad(self.good, MAX_SIGNATURES - 1), self.good]
        facts = self.validate(self.server(rrsigs), self.ds)
        self.assert_chain((VALIDATES,), facts)
        self.assertFalse(
            any(s.limited for s in facts.servers[0].soa_signatures)
        )
        # and then the first that isn't
        rrsigs = [*self.bad(self.good, MAX_SIGNATURES), self.good]
        facts = self.validate(self.server(rrsigs), self.ds)
        signature = facts.servers[0].soa_signatures[-1]
        self.assertEqual((), signature.results)
        self.assertTrue(signature.limited)
        self.assertEqual(NOT_CHECKED, signature.result)
        self.assert_chain((UNKNOWN, CHECK_LIMIT), facts)
        # nor when that one is checked, others may start with the rest
        facts = self.validate(self.server(reversed(rrsigs)), self.ds)
        self.assertEqual(VALID, facts.servers[0].soa_signatures[0].result)
        self.assert_chain((UNKNOWN, CHECK_LIMIT), facts)
        # the same for the DNSKEY records
        facts = self.validate(
            self.server(
                [self.good],
                dnskey_rrsigs=(
                    self.dnskey_rrsig,
                    *self.bad(self.dnskey_rrsig, MAX_SIGNATURES),
                ),
            ),
            self.ds,
        )
        self.assertEqual(VALID, facts.servers[0].dnskey_signatures[0].result)
        self.assert_chain((UNKNOWN, CHECK_LIMIT), facts)

    def test_dont_count(self):
        # those by no usable key don't take a check
        others = self.bad(f'SOA {DSA_RRSIG}', MAX_SIGNATURES + 1)
        facts = self.validate(self.server([*others, self.good]), self.ds)
        self.assert_chain((VALIDATES,), facts)

    def test_expired_last(self):
        # the current one is checked first, and that expired ones weren't is
        # no matter, validators don't check those
        others = self.bad(self.good, MAX_SIGNATURES + 1, '20260102000000')
        facts = self.validate(self.server([*others, self.good]), self.ds)
        signatures = facts.servers[0].soa_signatures
        self.assertEqual(VALID, signatures[0].result)
        self.assertEqual(
            [False] * MAX_SIGNATURES + [True, True],
            [s.limited for s in signatures],
        )
        self.assert_chain((VALIDATES,), facts)

    def test_expired_not_checked(self):
        # all of them expired, that's a failure whether they check out or not
        facts = self.validate(
            self.server(
                self.bad(self.good, MAX_SIGNATURES + 1, '20260102000000')
            ),
            self.ds,
        )
        self.assertIn(
            NOT_CHECKED, {s.result for s in facts.servers[0].soa_signatures}
        )
        self.assert_chain((FAILS, SOA_SIGNATURE), facts)

    def test_keys(self):
        # keys are tried in order, the one that signs is first or last
        lookalikes = lookalike_keys(self.ksk, 200)
        for others, signer_tried in (
            (lookalikes[-MAX_KEYS:], True),
            (lookalikes[:MAX_KEYS], False),
        ):
            served = (self.ksk, self.zsk, *((None, other) for other in others))
            observed = signed_server(served, (self.ksk,), (self.zsk,))
            facts = self.validate(observed, self.ds)
            (signature,) = facts.servers[0].dnskey_signatures
            self.assertEqual(MAX_KEYS, len(signature.results))
            self.assertTrue(signature.limited)
            self.assertEqual(
                VALID if signer_tried else NOT_CHECKED, signature.result
            )
            self.assert_chain((UNKNOWN, CHECK_LIMIT), facts)

            # a DS for one that was tried, it isn't by that so it fails
            # whatever the ones that weren't are, and one for one of those
            tried = [key.rdata for key, _ in signature.results]
            for other in others:
                facts = self.validate(observed, [ds_for(ZONE, (None, other))])
                self.assert_chain(
                    (
                        (FAILS, DNSKEY_SIGNATURE)
                        if other in tried
                        else (UNKNOWN, CHECK_LIMIT)
                    ),
                    facts,
                )

    def test_proven_failure(self):
        # that the DNSKEY records' weren't all checked doesn't hide that the
        # SOA record's has expired
        observed = self.server(
            self.bad(self.good, 1, '20260102000000'),
            dnskey_rrsigs=(
                *self.bad(self.dnskey_rrsig, MAX_SIGNATURES),
                self.dnskey_rrsig,
            ),
        )
        facts = self.validate(observed, self.ds)
        self.assert_chain((FAILS, SOA_SIGNATURE), facts)
        # another server that validates doesn't make up for one that can't be
        # told
        limited = self.server([*self.bad(self.good, MAX_SIGNATURES), self.good])
        good = self.server([self.good], name=NS2, address=ADDR2)
        facts = self.validate((good, limited), self.ds)
        self.assertEqual(UNKNOWN, facts.any_digest)
        self.assertEqual(UNKNOWN, facts.strongest_digest)


class TestDs(ValidateTestCase):
    def test_none(self):
        self.assert_chain((INSECURE, NO_DS), self.validate(server(), []))
        # not known, that's not the same
        facts = self.validate(server(), None)
        self.assertIsNone(facts.ds)
        self.assert_chain((UNKNOWN, DS_UNKNOWN), facts)

    def test_no_match(self):
        for ds in (WRONG_SHA256, f'12345 13 2 {"ab" * 32}'):
            facts = self.validate(server(), [ds])
            self.assertEqual((), facts.ds[0].matches)
            self.assert_chain((FAILS, NO_MATCHING_KEY), facts)
            # one that's left over does no harm
            facts = self.validate(server(), [KSK_DS, ds])
            self.assert_chain((VALIDATES,), facts)

    def test_zsk(self):
        # one for a key without the SEP flag works as well
        self.assert_chain((VALIDATES,), self.validate(server(), [ZSK_DS]))

    def test_dnskeys_unsigned_by_match(self):
        facts = self.validate(
            server(dnskey_rrsigs=(DNSKEY_RRSIG_ZSK,)), [KSK_DS]
        )
        self.assert_chain((FAILS, DNSKEY_SIGNATURE), facts)

    def test_unsupported_algorithm(self):
        # the only DS is for a key algorithm that validators don't support,
        # and it does match a served key: they disregard it
        observed = server(dnskeys=(KSK_TEXT, ZSK_TEXT, DSA_TEXT))
        ds = ds_for(ZONE, DSA)
        facts = self.validate(observed, [ds])
        (found,) = facts.ds
        self.assertEqual(UNSUPPORTED_ALGORITHM, found.problem)
        self.assertFalse(found.strongest)
        self.assertEqual(1, len(found.matches))
        self.assert_chain((INSECURE, NO_USABLE_DS), facts)

        # it doesn't count for which digest type is the strongest
        for algorithm, problem in (
            (3, UNSUPPORTED_ALGORITHM),
            (250, UNSUPPORTED_ALGORITHM),
            (5, FORBIDDEN_ALGORITHM),
            (7, FORBIDDEN_ALGORITHM),
        ):
            facts = self.validate(
                server(), [KSK_DS, f'1234 {algorithm} 4 {"ab" * 48}']
            )
            self.assertEqual([None, problem], [d.problem for d in facts.ds])
            self.assertEqual([True, False], [d.strongest for d in facts.ds])
            self.assert_chain((VALIDATES,), facts)

    def test_unknown_digest_type(self):
        facts = self.validate(server(), [GOST_DS])
        (found,) = facts.ds
        self.assertEqual(UNKNOWN_DIGEST_TYPE, found.problem)
        self.assertEqual((), found.matches)
        # validators that support it may well fail it
        self.assert_chain((UNKNOWN, DS_DIGEST_TYPE), facts)
        # not when they'd disregard it for its algorithm
        facts = self.validate(server(), [f'1234 5 3 {"ab" * 32}'])
        self.assert_chain((INSECURE, NO_USABLE_DS), facts)
        # next to ones that can be, validators that only use the strongest
        # may go by this one
        sha1_ds = ds_for(ZONE, fixed(KSK_TEXT), 1)
        for ds, any_digest, strongest_digest in (
            (KSK_DS, (VALIDATES,), (UNKNOWN, DS_DIGEST_TYPE)),
            (sha1_ds, (VALIDATES,), (UNKNOWN, DS_DIGEST_TYPE)),
            (WRONG_SHA256, (FAILS, NO_MATCHING_KEY), (FAILS, NO_MATCHING_KEY)),
        ):
            for parent_ds in ([GOST_DS, ds], [ds, GOST_DS]):
                facts = self.validate(server(), parent_ds)
                self.assert_chains(any_digest, strongest_digest, facts)
        # they don't when they'd disregard it for its algorithm
        facts = self.validate(server(), [f'1234 5 3 {"ab" * 32}', KSK_DS])
        self.assert_chain((VALIDATES,), facts)

    def test_sha1_digest(self):
        # a right SHA-1 one can't make up for a wrong SHA-256 one
        right = ds_for(ZONE, fixed(KSK_TEXT), 1)
        facts = self.validate(server(), [right, WRONG_SHA256])
        self.assertEqual(
            [(SUPERSEDED_DIGEST_TYPE, False), (None, True)],
            [(d.problem, d.strongest) for d in facts.ds],
        )
        self.assert_chain((FAILS, NO_MATCHING_KEY), facts)
        # it does count when the other one isn't used
        facts = self.validate(server(), [right, f'1234 250 2 {"ab" * 32}'])
        self.assert_chain((VALIDATES,), facts)

    def test_strongest_digest(self):
        for wrong in (WRONG_SHA384, f'12345 13 4 {"ab" * 48}'):
            facts = self.validate(server(), [KSK_DS, wrong])
            self.assertEqual(
                [(None, False), (None, True)],
                [(d.problem, d.strongest) for d in facts.ds],
            )
            self.assert_chains((VALIDATES,), (FAILS, NO_MATCHING_KEY), facts)

    def test_strongest_must_sign(self):
        # both a and b are served and have a DS, only a signs the DNSKEY
        # records and b's DS has the stronger digest
        a, b, zsk = make_key(), make_key(), make_key(flags=256)
        observed = signed_server((a, b, zsk), (a,), (zsk,))
        facts = self.validate(
            observed, [ds_for(ZONE, a, 2), ds_for(ZONE, b, 4)]
        )
        self.assert_chains((VALIDATES,), (FAILS, DNSKEY_SIGNATURE), facts)
        # the other way around both work
        facts = self.validate(
            observed, [ds_for(ZONE, a, 4), ds_for(ZONE, b, 2)]
        )
        self.assert_chain((VALIDATES,), facts)


class TestSha1Algorithms(ValidateTestCase):
    def setUp(self):
        self.ksk13, self.zsk13 = make_key(), make_key(flags=256)
        self.ksk5, self.zsk5 = make_key(5), make_key(5, flags=256)
        self.ds13 = ds_for(ZONE, self.ksk13)
        self.ds5 = ds_for(ZONE, self.ksk5)

    def test_only(self):
        for algorithm in (5, 7):
            ksk, zsk = make_key(algorithm), make_key(algorithm, flags=256)
            facts = self.validate(
                signed_server((ksk, zsk), (ksk,), (zsk,)), [ds_for(ZONE, ksk)]
            )
            self.assertEqual(FORBIDDEN_ALGORITHM, facts.ds[0].problem)
            self.assert_chain((INSECURE, NO_USABLE_DS), facts)

    def test_soa_signed_by_5_only(self):
        # there's a DS that validators use, so without a signature that they
        # do as well it's bogus, not insecure
        facts = self.validate(
            signed_server((self.ksk13, self.zsk5), (self.ksk13,), (self.zsk5,)),
            [self.ds13],
        )
        self.assert_chain((FAILS, SOA_SIGNATURE), facts)

    def test_mixed(self):
        served = (self.ksk13, self.zsk13, self.ksk5, self.zsk5)
        ksks = (self.ksk13, self.ksk5)
        zsks = (self.zsk13, self.zsk5)
        for expired, expected in (
            ((), (VALIDATES,)),
            # those by algorithm 5 are current and don't make up for it
            ((self.ksk13,), (FAILS, DNSKEY_SIGNATURE)),
            ((self.zsk13,), (FAILS, SOA_SIGNATURE)),
            (ksks[:1] + zsks[:1], (FAILS, DNSKEY_SIGNATURE)),
            # and aren't needed
            ((self.ksk5, self.zsk5), (VALIDATES,)),
        ):
            facts = self.validate(
                signed_server(served, ksks, zsks, expired=expired),
                [self.ds5, self.ds13],
            )
            self.assert_chain(expected, facts)

    def test_only_5_served(self):
        facts = self.validate(
            signed_server((self.ksk5, self.zsk5), (self.ksk5,), (self.zsk5,)),
            [self.ds5, self.ds13],
        )
        self.assert_chain((FAILS, NO_MATCHING_KEY), facts)


class TestServers(ValidateTestCase):
    def test_unsigned(self):
        for kwargs in (
            {'soa': answer('SOA', (SIGNED_SOA,), ())},
            {'soa': Answer()},
            {'dnskey_rrsigs': ()},
            {'dnskey': Answer()},
            # signatures without what they're of
            {'soa': answer('SOA', (), (SOA_RRSIG_ZSK,))},
            {'dnskey': answer('DNSKEY', (), (DNSKEY_RRSIG_KSK,))},
            # the SOA's enough to tell when that's all there is
            {
                'status': NO_ANSWER,
                'soa': answer('SOA', (SIGNED_SOA,), ()),
                'dnskey': None,
            },
            {'soa': None, 'dnskey': answer('DNSKEY', (KSK_TEXT,), ())},
        ):
            facts = self.validate(server(**kwargs), [KSK_DS])
            self.assertIs(False, facts.servers[0].signed)
            self.assertEqual((), facts.unchecked)
            self.assert_chain((FAILS, UNSIGNED), facts)
            # as it should be without a DS
            facts = self.validate(server(**kwargs), [])
            self.assert_chain((INSECURE, NO_DS), facts)

    def test_not_answered(self):
        for kwargs in (
            {'status': LAME, 'soa': None, 'dnskey': None},
            {'status': NO_ANSWER, 'dnskey': None},
            {'soa': None},
        ):
            observed = server(**kwargs)
            facts = self.validate(observed, [KSK_DS])
            self.assertIsNone(facts.servers[0].signed)
            self.assertEqual(facts.servers, facts.unchecked)
            self.assertIs(observed, facts.unchecked[0].observation)
            self.assertFalse(facts.complete)
            self.assert_chain((UNKNOWN, NOT_ANSWERED), facts)

            # it's left out of the zone's outcome but not dropped
            facts = self.validate((server(), observed), [KSK_DS])
            self.assertEqual(VALIDATES, facts.any_digest)
            self.assertEqual(VALIDATES, facts.strongest_digest)
            self.assertEqual(facts.servers[1:], facts.unchecked)
            self.assertFalse(facts.complete)

            # what the DS records settle doesn't depend on it
            facts = self.validate(observed, [])
            self.assertEqual(facts.servers, facts.unchecked)
            self.assert_chain((INSECURE, NO_DS), facts)

    def test_no_servers(self):
        for parent_ds, expected in (
            ([KSK_DS], UNKNOWN),
            (None, UNKNOWN),
            ([], INSECURE),
        ):
            facts = self.validate((), parent_ds)
            self.assertEqual(expected, facts.any_digest)
            self.assertEqual(expected, facts.strongest_digest)
            self.assertFalse(facts.complete)

    def test_complete(self):
        # it carries over what the observation missed
        for kwargs in (
            {'nameserver_errors': {NS2: 'it has no addresses'}},
            {'budget_exhausted': True},
        ):
            facts = self.validate(server(), [KSK_DS], **kwargs)
            self.assertEqual(VALIDATES, facts.any_digest)
            self.assertFalse(facts.complete)

    def test_ns_not_answered(self):
        # the rest was, but there may be nameservers only it would have shown
        good = server(name=NS2, address=ADDR2)
        for in_parent in (True, False):
            observed = server(ns=None, status=NO_ANSWER, in_parent=in_parent)
            for servers in ((observed,), (good, observed)):
                facts = self.validate(servers, [KSK_DS])
                self.assertEqual(VALIDATES, facts.any_digest)
                self.assertEqual(Chain(VALIDATES), facts.servers[-1].any_digest)
                self.assertEqual((), facts.unchecked)
                self.assertFalse(facts.complete)
        # saying that there are none is an answer
        facts = self.validate(server(ns=Answer()), [KSK_DS])
        self.assertTrue(facts.complete)

    def test_worst(self):
        ksk, zsk = make_key(), make_key(flags=256)
        ds = [ds_for(ZONE, ksk)]
        good = signed_server((ksk, zsk), (ksk,), (zsk,))
        bad = server(name=NS2, address=ADDR2)
        away = ServerObservation(NS2, ADDR2, status=UNREACHABLE)
        for servers, expected in (
            ((good, good), VALIDATES),
            ((good, bad), FAILS),
            ((away, bad, good), FAILS),
            ((away, good), VALIDATES),
        ):
            facts = self.validate(servers, ds)
            self.assertEqual(expected, facts.any_digest)
            self.assertEqual(expected, facts.strongest_digest)

        # one that can't be told isn't validating, one that fails still fails
        def unsupported(rrset_, rrsig, keys, **kwargs):
            raise dns.dnssec.UnsupportedAlgorithm('not here')

        with patch('dns.dnssec.validate_rrsig', unsupported):
            facts = self.validate((good,), ds)
            self.assertEqual(UNKNOWN, facts.any_digest)
            facts = self.validate((good, bad), ds)
            self.assertEqual(FAILS, facts.any_digest)

    def test_keys_differ(self):
        # mid rollover each serves and signs with another key and the parent
        # has a DS for both
        a, b, zsk = make_key(), make_key(), make_key(flags=256)
        ns1 = signed_server((a, zsk), (a,), (zsk,))
        ns2 = signed_server((b, zsk), (b,), (zsk,), name=NS2, address=ADDR2)
        ds_a, ds_b = ds_for(ZONE, a), ds_for(ZONE, b)
        facts = self.validate((ns1, ns2), [ds_a, ds_b])
        self.assertEqual(VALIDATES, facts.any_digest)
        self.assertEqual(VALIDATES, facts.strongest_digest)
        self.assertEqual(
            [[ns1], [ns2]], [[m.server for m in d.matches] for d in facts.ds]
        )

        # with only a's one of them fails
        facts = self.validate((ns1, ns2), [ds_a])
        self.assertEqual(
            [Chain(VALIDATES), Chain(FAILS, NO_MATCHING_KEY)],
            [s.any_digest for s in facts.servers],
        )
        self.assertEqual(FAILS, facts.any_digest)

        # digest types that differ, each kind of validator sees another zone
        facts = self.validate((ns1, ns2), [ds_a, ds_for(ZONE, b, 4)])
        self.assertEqual(VALIDATES, facts.any_digest)
        self.assertEqual(
            [Chain(FAILS, NO_MATCHING_KEY), Chain(VALIDATES)],
            [s.strongest_digest for s in facts.servers],
        )
        self.assertEqual(FAILS, facts.strongest_digest)
