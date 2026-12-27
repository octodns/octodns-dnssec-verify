#
# An independent model of how validating resolvers see a server, to compare the
# package with. It shares nothing with the package, and only parsing records
# and their wire format with dnspython: the signatures are checked with
# cryptography directly.
#

import struct
from hashlib import sha1, sha256, sha384
from itertools import product

import dns.name
import dns.rdata
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

SECURE = 'secure'
BOGUS = 'bogus'
INSECURE = 'insecure'

# Resolvers differ in whether they only use DS records of the strongest digest
# type there is and in whether they still accept RSASHA1
POLICIES = tuple(product((False, True), repeat=2))

_MODERN = {8, 10, 13, 14, 15, 16}
_DIGESTS = {1: sha1, 2: sha256, 4: sha384}
_RSA_HASHES = {5: hashes.SHA1, 7: hashes.SHA1, 8: hashes.SHA256}


def _key_tag(key):
    # RFC 4034 appendix B
    wire = key.to_wire()
    wire += b'\0' * (len(wire) % 2)
    total = sum(word for (word,) in struct.iter_unpack('!H', wire))
    return (total + (total >> 16)) & 0xFFFF


def _checks_out(key, signature, data):
    public = key.key
    if key.algorithm in _RSA_HASHES:
        length = public[0]
        public_key = rsa.RSAPublicNumbers(
            int.from_bytes(public[1 : 1 + length], 'big'),
            int.from_bytes(public[1 + length :], 'big'),
        ).public_key()
        args = (padding.PKCS1v15(), _RSA_HASHES[key.algorithm]())
    else:
        assert key.algorithm == 13
        if len(public) != 64:
            return False
        public_key = ec.EllipticCurvePublicNumbers(
            int.from_bytes(public[:32], 'big'),
            int.from_bytes(public[32:], 'big'),
            ec.SECP256R1(),
        ).public_key()
        signature = encode_dss_signature(
            int.from_bytes(signature[:32], 'big'),
            int.from_bytes(signature[32:], 'big'),
        )
        args = (ec.ECDSA(hashes.SHA256()),)
    try:
        public_key.verify(signature, data, *args)
    except InvalidSignature:
        return False
    return True


def _signed(answer, keys, now, cache):
    # whether one of the keys has a good signature over the answer's records
    owner = answer.rrset.name.canonicalize()
    for rrsig in answer.rrsig:
        if not (
            rrsig.inception <= now <= rrsig.expiration
            and rrsig.expiration - rrsig.inception < 2**31
            and rrsig.signer == owner
            and rrsig.labels == len(owner.labels) - 1
            and rrsig.type_covered == answer.rrset.rdtype
        ):
            continue
        head = owner.to_wire() + struct.pack(
            '!HHI', answer.rrset.rdtype, 1, rrsig.original_ttl
        )
        data = rrsig.to_wire(origin=None)[: -len(rrsig.signature)] + b''.join(
            head + struct.pack('!H', len(wire)) + wire
            for wire in sorted(r.to_digestable() for r in answer.rrset)
        )
        for key in keys:
            if (key.algorithm, _key_tag(key)) != (
                rrsig.algorithm,
                rrsig.key_tag,
            ):
                continue
            case = (key.to_wire(), rrsig.signature, data)
            if case not in cache:
                cache[case] = _checks_out(key, rrsig.signature, data)
            if cache[case]:
                return True
    return False


def look(zone_name, server, parent_ds, policy, now, cache, keys_from=None):
    '''
    How a resolver with the given policy sees a server that answers as in a
    ServerObservation, with the parent having the given DS records, RDATA text.
    ``cache`` is a dict to keep results of checking signatures in.

    ``keys_from`` is another server that the resolver already has the DNSKEY
    records from, it doesn't ask for them again then and goes by those.
    '''
    only_strongest, accepts_sha1 = policy
    algorithms = _MODERN | ({5, 7} if accepts_sha1 else set())
    usable = [
        ds
        for ds in (dns.rdata.from_text('IN', 'DS', text) for text in parent_ds)
        if ds.algorithm in algorithms and ds.digest_type in _DIGESTS
    ]
    strongest = max((ds.digest_type for ds in usable), default=None)
    usable = [
        ds
        for ds in usable
        if ds.digest_type == strongest
        or (ds.digest_type != 1 and not only_strongest)
    ]
    if not usable:
        return INSECURE
    soa, dnskey = server.soa, (keys_from or server).dnskey
    if not (soa.rrset and soa.rrsig and dnskey.rrset and dnskey.rrsig):
        return BOGUS
    keys = [
        key
        for key in dnskey.rrset
        if key.flags & 0x0180 == 0x0100
        and key.protocol == 3
        and key.algorithm in algorithms
    ]
    owner = dns.name.from_text(zone_name).canonicalize().to_wire()
    trusted = [
        key
        for key in keys
        if any(
            (ds.algorithm, ds.key_tag) == (key.algorithm, _key_tag(key))
            and _DIGESTS[ds.digest_type](owner + key.to_wire()).digest()
            == ds.digest
            for ds in usable
        )
    ]
    if _signed(dnskey, trusted, now, cache) and _signed(soa, keys, now, cache):
        return SECURE
    return BOGUS
