#
# Finds a zone's delegation at its parent and its nameservers' addresses
#
# This is the only module that uses octoDNS core's private API. Each use is
# marked with "core private:".
#

from collections import namedtuple
from logging import getLogger

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.resolver

from octodns.idna import idna_decode

try:
    # core private: _IterativeLookup
    from octodns.dnssec import (
        EDNS_PAYLOAD,
        MAX_REFERRALS,
        METHODS,
        ROOT_SERVERS,
        DsLookupError,
        _IterativeLookup,
    )
except ImportError as e:
    raise ImportError(
        'octodns-dnssec-verify needs a newer version of octoDNS, the one '
        'that\'s installed doesn\'t have the DNSSEC lookups it uses: '
        f'{e}'
    ) from e

log = getLogger('DnssecVerify')


class NotDelegatedError(DsLookupError):
    '''
    The authoritative servers for the zone that would be a name's parent
    answered that the name isn't delegated: there are no NS records for it
    there, or it doesn't exist at all.
    '''

    def __init__(self, message, parent, exists):
        super().__init__(message)
        #: The zone whose servers answered, a :class:`dns.name.Name`.
        self.parent = parent
        #: False when they said the name doesn't exist (NXDOMAIN).
        self.exists = exists


class Delegation(
    namedtuple('Delegation', ('parent', 'nameservers', 'glue', 'shared'))
):
    '''
    A zone's delegation, as its parent's servers gave it.

    - **parent**: The parent zone, whose servers answered, a
      :class:`dns.name.Name`.
    - **nameservers**: The names of the nameservers it delegates to, a sorted
      list of :class:`dns.name.Name`.
    - **glue**: The addresses of the nameservers the referral had usable glue
      for, a dict of :class:`dns.name.Name` to a list of str.
    - **shared**: True when the parent's servers serve the zone as well and
      answered from its apex, so that the parent's side of the delegation
      can't be seen on its own.
    '''

    __slots__ = ()


class _DelegationLookup(_IterativeLookup):
    '''
    Adds finding a zone's delegation to core's iterative lookup, which on its
    own follows referrals past it, to the zone's own servers.
    '''

    # core private: overrides _log, called by the methods it inherits
    def _log(self, msg, *args):
        log.info('lookup: zone=%s, ' + msg, self.decoded_zone_name, *args)

    def addresses(self, ns_name, rdtype):
        '''
        A nameserver's addresses of one type, looked up from the root servers.
        '''
        # core private: _lookup_addresses, depth 1 as it's for a nameserver
        return self._lookup_addresses(ns_name, rdtype, 1)

    def delegation(self, name, start=None):
        '''
        Find a zone's delegation, the nameservers its parent's servers refer
        it to, by following referrals until the referral to ``name`` itself.

        :param name: The zone's name.
        :type name: dns.name.Name
        :param start: Where to start instead of the root servers, a zone and
                      its servers' addresses.
        :type start: tuple(dns.name.Name, list[str]) or None

        :return: The delegation.
        :rtype: Delegation

        :raises NotDelegatedError: When the authoritative servers say
                 ``name`` isn't delegated.
        :raises dns.exception.DNSException: When no delegation can be found.
        '''
        zone, response, ns_names = self._walk(name, start)
        if ns_names is not None:
            glue = {}
            for rrset in response.additional:
                if (
                    rrset.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA)
                    and rrset.name in ns_names
                    and rrset.name.is_subdomain(zone)
                ):
                    glue.setdefault(rrset.name, []).extend(
                        rdata.address for rdata in rrset
                    )
            return Delegation(zone, ns_names, glue, False)
        if response.rcode() == dns.rcode.NXDOMAIN:
            raise NotDelegatedError(
                f'the authoritative servers for {zone} say {name} doesn\'t '
                'exist, it isn\'t delegated in public DNS',
                zone,
                False,
            )
        rrset = response.get_rrset(
            response.answer, name, dns.rdataclass.IN, dns.rdatatype.NS
        )
        if not rrset:
            raise NotDelegatedError(
                f'the authoritative servers for {zone} have no delegation '
                f'for {name}, it\'s a name inside {zone} rather than a zone '
                'of its own',
                zone,
                True,
            )
        # the parent's servers serve the zone too and answered from its apex
        return Delegation(
            zone, sorted(rdata.target for rdata in rrset), {}, True
        )

    def _walk(self, name, start):
        '''
        Follow referrals from the root servers, or ``start``, to the referral
        to ``name`` itself, or to an authoritative response to an NS query for
        it if that comes first. It's core's ``query``, which can't start
        elsewhere or stop at the referral.

        :return: The zone whose servers answered, their response and, for
                 the referral to ``name``, its nameserver names, None for an
                 authoritative response.
        '''
        query = dns.message.make_query(
            name, dns.rdatatype.NS, use_edns=0, payload=EDNS_PAYLOAD
        )
        query.flags &= ~dns.flags.RD
        if start is None:
            zone = dns.name.root
            addresses = [server[1] for server in ROOT_SERVERS] + [
                server[2] for server in ROOT_SERVERS
            ]
        else:
            zone, addresses = start
        for _ in range(MAX_REFERRALS):
            referral = None
            # core private: _responses
            for address, response in self._responses(query, addresses):
                aa = response.flags & dns.flags.AA
                rcode = response.rcode()
                if aa and rcode in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
                    self._log(
                        '%s, for %s, answered %s NS: %s',
                        address,
                        zone,
                        name,
                        dns.rcode.to_text(rcode),
                    )
                    return zone, response, None
                if aa:
                    why = f'authoritative {dns.rcode.to_text(rcode)}'
                else:
                    # core private: _referral
                    referral, why = self._referral(
                        name, dns.rdatatype.NS, zone, response
                    )
                if referral:
                    break
                self._log(
                    'unusable response from %s, for %s, to %s NS: %s',
                    address,
                    zone,
                    name,
                    why,
                )
            if referral is None:
                raise DsLookupError(
                    f'no usable response from the servers for {zone} to '
                    f'{name} NS'
                )
            bailiwick = zone
            zone, ns_names = referral
            self._log(
                '%s, for %s, referred %s NS to %s: %s',
                address,
                bailiwick,
                name,
                zone,
                ', '.join(n.to_text() for n in ns_names),
            )
            if zone == name:
                return bailiwick, response, ns_names
            # core private: _addresses
            addresses = self._addresses(ns_names, bailiwick, response, 0)
        raise DsLookupError(
            f'gave up on {name} NS after {MAX_REFERRALS} referrals'
        )


def _check_method(method):
    if method not in METHODS:
        raise ValueError(f'Unknown lookup method: {method}')


def nameserver_addresses(zone_name, ns_name, method='resolver'):
    '''
    Look up a nameserver's IPv4 and IPv6 addresses.

    :param zone_name: The (IDNA encoded) name of the zone it's a nameserver
                      of, for logging.
    :type zone_name: str
    :param ns_name: The nameserver's name.
    :type ns_name: dns.name.Name
    :param method: ``resolver`` to use the system's resolver or
                   ``authoritative`` to follow referrals from the root
                   servers.
    :type method: str

    :return: The addresses, IPv4 before IPv6, empty if it has none. When only
             one of the two lookups worked, what that one found.
    :rtype: list[str]

    :raises dns.exception.DNSException: When a lookup failed and no addresses
                                        were found.
    :raises ValueError: When ``method`` isn't a known lookup method.
    '''
    _check_method(method)
    lookup = _DelegationLookup(idna_decode(zone_name))
    addresses = []
    error = None
    for rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
        try:
            if method == 'resolver':
                answer = dns.resolver.resolve(ns_name.to_text(), rdtype)
                addresses.extend(rdata.address for rdata in answer)
            else:
                addresses.extend(lookup.addresses(ns_name, rdtype))
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            continue
        except dns.exception.DNSException as e:
            error = e
    if not addresses and error is not None:
        raise error
    return addresses


def _resolver_parent_servers(name):
    '''
    Find the zone's parent zone and its servers' addresses with the
    system's resolver, the closest ancestor of ``name`` that has NS records.
    '''
    parent = name.parent()
    while True:
        try:
            answer = dns.resolver.resolve(parent.to_text(), 'NS')
            break
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            # past the root this raises dns.name.NoParent, a DNSException
            parent = parent.parent()
    addresses = []
    for rdata in answer:
        try:
            addresses.extend(nameserver_addresses(name.to_text(), rdata.target))
        except dns.exception.DNSException as e:
            log.info(
                'lookup: couldn\'t look up the addresses of %s: %s',
                rdata.target,
                e,
            )
    if not addresses:
        raise dns.exception.DNSException(
            'the system\'s resolver found no addresses for the nameservers '
            f'of the parent zone {parent}'
        )
    return parent, addresses


def find_delegation(zone_name, method='resolver'):
    '''
    Find a zone's delegation by asking its parent's authoritative servers
    directly, without recursion.

    :param zone_name: The zone's (IDNA encoded) name.
    :type zone_name: str
    :param method: How to find the parent's servers, ``resolver`` to use the
                   system's resolver or ``authoritative`` to follow referrals
                   from the root servers without it.
    :type method: str

    :return: The delegation.
    :rtype: Delegation

    :raises NotDelegatedError: When the authoritative servers say the zone
                               isn't delegated.
    :raises dns.exception.DNSException: When the delegation can't be found.
    :raises ValueError: When ``method`` isn't a known lookup method.
    '''
    _check_method(method)
    name = dns.name.from_text(zone_name)
    start = _resolver_parent_servers(name) if method == 'resolver' else None
    return _DelegationLookup(idna_decode(zone_name)).delegation(
        name, start=start
    )
