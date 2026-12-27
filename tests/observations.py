#
# Observations of a zone made by hand. It needs a version of octoDNS with
# octodns.dnssec, so tests import it once they know there is one.
#

import dns.name
import dns.rdata

# this imports dns.dnssec too, without the warnings that it gives
from helpers import (
    DNSKEY_RRSIG_KSK,
    DNSKEY_RRSIG_ZSK,
    KSK_TEXT,
    SIGNED_SOA,
    SOA_RRSIG_ZSK,
    ZSK_TEXT,
    ds_for,
    rrset,
    sign,
)

from octodns_dnssec_verify.observe import Answer, ServerObservation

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
