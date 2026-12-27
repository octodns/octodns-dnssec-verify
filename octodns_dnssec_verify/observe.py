#
# Asks a zone's nameservers what they serve, directly
#

import errno
from collections.abc import Mapping
from dataclasses import dataclass, field
from logging import getLogger
from time import monotonic
from types import MappingProxyType

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from octodns.idna import idna_decode

from .lookup import (
    EDNS_PAYLOAD,
    QUERY_TIMEOUT,
    Addresses,
    Delegation,
    NotDelegatedError,
    find_delegation,
    glue_addresses,
    nameserver_addresses,
)

log = getLogger('DnssecVerify')

# Seconds to spend on one zone by default. A healthy zone takes a few. An
# address that doesn't answer costs one QUERY_TIMEOUT, so this leaves room for
# more than a dozen of them. Running out makes a zone unverifiable, so it's
# meant to only happen to zones that are in trouble.
ZONE_BUDGET = 60

# How many nameservers to ask for one zone, counting those of its delegation,
# which always are. Each one's NS records can name more, without end when
# they're made up as they're asked for. The root and the largest TLDs have 13.
MAX_NAMESERVERS = 32

# What came of asking a nameserver at one of its addresses.
#: It answered every query with authority.
OK = 'ok'
#: It can't be reached from this host at all, e.g. IPv6 without a route.
UNREACHABLE = 'unreachable'
#: It didn't answer, or not with something usable.
NO_ANSWER = 'no-answer'
#: It answered, but not with authority for the zone, maybe with authority for
#: one above it.
LAME = 'lame'
#: The zone's time ran out first, this says nothing about the nameserver.
UNCHECKED = 'unchecked'


# What sending a query gives when this host has no route to an address, e.g. for
# having no IPv6 or a VPN that blocks it. Unlike a timeout or a refusal that
# isn't about the server.
_NO_ROUTE_ERRNOS = {
    errno.EADDRNOTAVAIL,
    errno.EAFNOSUPPORT,
    errno.EHOSTUNREACH,
    errno.ENETDOWN,
    errno.ENETUNREACH,
}


class BudgetExhaustedError(dns.exception.DNSException):
    '''
    The time allowed for a zone ran out.
    '''


class Budget(object):
    '''
    The time that can be spent on one zone. It starts when it's created.

    It's checked before each query to the zone's nameservers, whose timeout is
    cut to what's left, and before finding the delegation and looking up each
    nameserver's addresses. Those lookups can't be interrupted, they have
    limits of their own, so a zone can take longer than its budget by as much
    as the one that was under way.
    '''

    def __init__(self, seconds=ZONE_BUDGET):
        '''
        :param seconds: How long the zone can take.
        :type seconds: int or float
        '''
        self.seconds = seconds
        #: Whether anything was given up on because the time ran out.
        self.exhausted = False
        self._deadline = monotonic() + seconds

    def remaining(self):
        '''
        :return: The seconds left, 0 when there are none.
        :rtype: int or float
        '''
        return max(0, self._deadline - monotonic())

    def exhaust(self):
        '''
        Note that something is given up on for lack of time.

        :return: The error to raise.
        :rtype: BudgetExhaustedError
        '''
        self.exhausted = True
        return BudgetExhaustedError(
            f'the {self.seconds:g} seconds allowed for the zone ran out'
        )

    def check(self):
        '''
        :return: The seconds left, more than 0.
        :rtype: int or float

        :raises BudgetExhaustedError: When there are none.
        '''
        remaining = self.remaining()
        if not remaining:
            raise self.exhaust()
        return remaining


@dataclass(frozen=True)
class Answer:
    '''
    A nameserver's authoritative answer to one query. Both are None when it
    said there are no such records.
    '''

    #: The records asked for.
    rrset: dns.rrset.RRset | None = None
    #: The signatures covering them.
    rrsig: dns.rrset.RRset | None = None


@dataclass(frozen=True)
class ServerObservation:
    '''
    What one of a zone's nameservers answered at one of its addresses.

    :attr:`soa`, :attr:`dnskey` and :attr:`ns` are None when that query wasn't
    answered with authority, or wasn't made because one before it wasn't. The
    ones that were answered are kept whatever the status.
    '''

    #: The nameserver's name.
    name: dns.name.Name
    address: str
    #: One of the status constants, e.g. :data:`OK`.
    status: str = OK
    #: Whether the parent delegates to it, or the zone's own NS records that its
    #: servers answered with have it when that's
    #: :attr:`~ZoneObservation.shared`. Otherwise it's only in the NS records
    #: that other nameservers have for the zone, or see :attr:`of_parent`.
    in_parent: bool = True
    #: Whether it was asked for being one of the parent's nameservers, when the
    #: delegation is :attr:`~ZoneObservation.shared` and doesn't have it.
    of_parent: bool = False
    soa: Answer | None = None
    dnskey: Answer | None = None
    ns: Answer | None = None
    #: The zone it serves instead, one above this one, when that's why it's
    #: :data:`LAME`.
    ancestor: dns.name.Name | None = None
    #: Whether it's :data:`UNREACHABLE` because this host has no route to the
    #: address, going by the error, rather than for something else.
    no_route: bool = False
    #: Why the status isn't :data:`OK`. May quote DNS answers, escape it
    #: before showing it.
    error: str | None = None


@dataclass(frozen=True)
class ZoneObservation:
    '''
    What was seen of a zone in live DNS, see :func:`observe`.
    '''

    #: The zone's (IDNA encoded) name.
    zone_name: str
    #: How the delegation and addresses were looked up, ``resolver`` or
    #: ``authoritative``.
    method: str = 'resolver'
    #: None when it couldn't be found, then nothing below was looked at.
    delegation: Delegation | None = None
    #: What kept the delegation from being found.
    delegation_error: dns.exception.DNSException | None = None
    #: One for each address of each nameserver that was asked: all of the
    #: delegation's, and those only in the zone's own NS records up to a total
    #: of :data:`MAX_NAMESERVERS`. The ones left out for that are in
    #: :attr:`nameserver_errors`. When the delegation is :attr:`shared` also
    #: the parent's nameservers that serve the zone at some address, the others
    #: are only in :attr:`parent_errors`.
    servers: tuple[ServerObservation, ...] = ()
    #: Why a nameserver may have addresses that were never asked: looking up
    #: some or all of them failed, it has none, or it wasn't asked at all for
    #: :data:`MAX_NAMESERVERS`. Those that are known, from
    #: the lookup or the parent's glue, are in :attr:`servers` all the same.
    #: May quote DNS answers, escape it before showing it.
    nameserver_errors: Mapping[dns.name.Name, str] = field(
        default_factory=lambda: MappingProxyType({})
    )
    #: When the delegation is :attr:`shared`, the parent's nameservers that
    #: aren't known to serve the zone at each of their addresses, and why, or
    #: that may lead to others that aren't. They can be in the delegation and
    #: in :attr:`servers` as well. May quote DNS answers, escape it before
    #: showing it.
    parent_errors: Mapping[dns.name.Name, str] = field(
        default_factory=lambda: MappingProxyType({})
    )
    #: Whether anything wasn't checked because the zone's time ran out.
    budget_exhausted: bool = False

    @property
    def not_delegated(self):
        '''
        The parent's answer that the zone isn't delegated, None when it is or
        when that isn't known.
        '''
        error = self.delegation_error
        return error if isinstance(error, NotDelegatedError) else None

    @property
    def shared(self):
        '''
        Whether the parent's servers serve the zone as well, see
        :class:`~octodns_dnssec_verify.lookup.Delegation`.
        '''
        return self.delegation is not None and self.delegation.shared

    @property
    def delegation_unseen(self):
        '''
        Whether the parent may have another delegation for the zone than what
        was seen. It may when it's :attr:`shared`, unless each of the parent's
        nameservers that the lookup or their own NS records led to answered for
        the zone at every address, that includes the ones that the parent is
        delegated to, and the server that the delegation is from is one of the
        :attr:`servers`.
        '''
        if not self.shared:
            return False
        delegation = self.delegation
        return bool(
            self.parent_errors
            or not delegation.parent_nameservers
            or not delegation.parent_delegated
            or delegation.answered_by not in {s.address for s in self.servers}
        )

    @property
    def unreachable_family(self):
        '''
        ``IPv4`` or ``IPv6`` when this host has no route to any of the
        nameservers' addresses of that kind and some address of the other kind
        answered every query. None when there's no such family. It says nothing
        about other addresses, this host may be able to reach those.
        '''
        for family, other in (('IPv6', 'IPv4'), ('IPv4', 'IPv6')):
            servers = [s for s in self.servers if _family(s) == family]
            if (
                servers
                and all(s.no_route for s in servers)
                and any(
                    s.status == OK and _family(s) == other for s in self.servers
                )
            ):
                return family
        return None

    @property
    def set_aside(self):
        '''
        The servers that don't count for whether the zone was fully looked at:
        those of the :attr:`unreachable_family` whose nameserver answered every
        query at another address.
        '''
        family = self.unreachable_family
        answered = {s.name for s in self.servers if s.status == OK}
        return tuple(
            s
            for s in self.servers
            if family == _family(s) and s.name in answered
        )


def _family(server):
    return 'IPv6' if ':' in server.address else 'IPv4'


def _error(e):
    if isinstance(e, dns.exception.Timeout):
        return 'no answer, timed out'
    return str(e) or e.__class__.__name__


def _send(send, query, address, budget, **kwargs):
    timeout = min(QUERY_TIMEOUT, budget.check())
    try:
        return send(query, address, timeout=timeout, **kwargs)
    except dns.exception.Timeout as e:
        if timeout < QUERY_TIMEOUT:
            # it wasn't given the usual time to answer, that's not on it
            raise budget.exhaust() from e
        raise


def _ask(name, rdtype, address, budget):
    '''
    Ask a server for a name's records and their signatures, without recursion,
    over UDP and then over TCP when the UDP response is truncated.

    :return: The response and the answer in it.
    :rtype: tuple(dns.message.Message, Answer)
    '''
    query = dns.message.make_query(
        name, rdtype, use_edns=0, payload=EDNS_PAYLOAD, want_dnssec=True
    )
    query.flags &= ~dns.flags.RD
    try:
        response = _send(
            dns.query.udp, query, address, budget, raise_on_truncation=True
        )
    except dns.message.Truncated:
        try:
            response = _send(dns.query.tcp, query, address, budget)
        except OSError as e:
            # it answered over UDP, so it's reachable, it's failing
            raise dns.exception.DNSException(
                'its UDP answer was truncated and retrying over TCP failed: '
                f'{e}'
            ) from e
        if response.flags & dns.flags.TC:
            # what's missing from it can't be told from what there isn't
            raise dns.exception.DNSException(
                'its answer was truncated over TCP as well as UDP'
            )
    rrset = response.get_rrset(response.answer, name, dns.rdataclass.IN, rdtype)
    rrsig = response.get_rrset(
        response.answer,
        name,
        dns.rdataclass.IN,
        dns.rdatatype.RRSIG,
        covers=rdtype,
    )
    return response, Answer(rrset, rrsig)


def _ancestor(name, response):
    '''
    The zone above ``name`` that a response without the records asked for
    comes from, going by the SOA record that comes with those, None when it's
    from the zone itself or doesn't say.
    '''
    for rrset in response.authority:
        if (
            rrset.rdtype == dns.rdatatype.SOA
            and name != rrset.name
            and name.is_subdomain(rrset.name)
        ):
            return rrset.name
    return None


def _probe(zone_name, ns_name, address, budget, **kwargs):
    '''
    Ask one of the zone's nameservers, at one of its addresses, for the zone's
    SOA, DNSKEY and NS records. It stops at the first query that fails.
    ``kwargs`` are for the ServerObservation.

    :rtype: ServerObservation
    '''
    name = dns.name.from_text(zone_name)
    status = OK
    error = None
    ancestor = None
    no_route = False
    answers = {}
    for rdtype in (dns.rdatatype.SOA, dns.rdatatype.DNSKEY, dns.rdatatype.NS):
        type_text = dns.rdatatype.to_text(rdtype)
        try:
            response, answer = _ask(name, rdtype, address, budget)
        except BudgetExhaustedError as e:
            status = UNCHECKED
            error = f'{type_text} query: {e}'
            break
        except OSError as e:
            if answers:
                # it did answer before
                status = NO_ANSWER
                error = f'{type_text} query: {_error(e)}'
            else:
                status = UNREACHABLE
                no_route = e.errno in _NO_ROUTE_ERRNOS
                error = f'can\'t be reached from here: {_error(e)}'
            break
        except (EOFError, dns.exception.DNSException) as e:
            status = NO_ANSWER
            error = f'{type_text} query: {_error(e)}'
            break
        rcode = response.rcode()
        aa = response.flags & dns.flags.AA
        if not aa or rcode != dns.rcode.NOERROR:
            status = LAME
            error = (
                f'answered the {type_text} query with '
                f'{dns.rcode.to_text(rcode)}{"" if aa else " without authority"}'
                ', it doesn\'t serve the zone'
            )
            break
        if answer.rrset is None:
            ancestor = _ancestor(name, response)
            if ancestor is not None:
                status = LAME
                error = (
                    f'answered the {type_text} query with authority for '
                    f'{ancestor}, it doesn\'t serve the zone'
                )
                break
        answers[type_text.lower()] = answer
    log.info(
        'observe: zone=%s, %s (%s): %s%s',
        idna_decode(zone_name),
        ns_name,
        address,
        status,
        f', {error}' if error else '',
    )
    return ServerObservation(
        name=ns_name,
        address=address,
        status=status,
        ancestor=ancestor,
        no_route=no_route,
        error=error,
        **answers,
        **kwargs,
    )


def _parent_ns(parent, address, budget):
    '''
    The nameservers that the parent has in its own NS records, by one of its
    servers.

    :return: Their names, sorted, the addresses that came with them, and why
             they aren't known, None when they are.
    :rtype: tuple(list[dns.name.Name], dict[dns.name.Name, list[str]], str or
                  None)
    '''
    try:
        response, answer = _ask(parent, dns.rdatatype.NS, address, budget)
    except (OSError, EOFError, dns.exception.DNSException) as e:
        return [], {}, f'{parent} NS query: {_error(e)}'
    if not response.flags & dns.flags.AA or answer.rrset is None:
        return [], {}, f'it has no NS records for {parent}'
    names = sorted(rdata.target for rdata in answer.rrset)
    return names, glue_addresses(response, names, parent), None


def observe(zone_name, method='resolver', budget=None):
    '''
    Look at a zone in live DNS: find its delegation at the parent and ask its
    nameservers, at each of their addresses, for the zone's SOA, DNSKEY and NS
    records and their signatures. Those in the delegation are always asked,
    those only in the zone's own NS records up to a total of
    :data:`MAX_NAMESERVERS`. The ones left out for that are in
    :attr:`ZoneObservation.nameserver_errors`.

    When the parent's servers serve the zone too its side of the delegation
    can't be seen. The parent's nameservers are asked as well then, also for the
    parent's own NS records and the ones in those, within the same total. The
    ones that serve the zone count as its nameservers, see
    :attr:`ZoneObservation.parent_errors` for the others.

    The nameservers are asked directly whatever the ``method``, a resolver's
    answer wouldn't show differences between them. The zone's DS records at
    its parent aren't looked up, see :func:`octodns.dnssec.parent_ds`.

    :param zone_name: The zone's (IDNA encoded) name.
    :type zone_name: str
    :param method: How to find the delegation and the nameservers' addresses,
                   ``resolver`` or ``authoritative``, see
                   :func:`~octodns_dnssec_verify.lookup.find_delegation`.
    :type method: str
    :param budget: The time the zone can take, by default a new
                   :class:`Budget` of :data:`ZONE_BUDGET` seconds.
    :type budget: Budget or None

    :return: What was seen. Failed lookups and queries are part of it, they
             don't raise.
    :rtype: ZoneObservation

    :raises ValueError: When ``method`` isn't a known lookup method.
    '''
    decoded_zone_name = idna_decode(zone_name)
    if budget is None:
        budget = Budget()
    try:
        budget.check()
        delegation = find_delegation(zone_name, method)
    except dns.exception.DNSException as e:
        log.info(
            'observe: zone=%s, %s: %s',
            decoded_zone_name,
            (
                'not delegated'
                if isinstance(e, NotDelegatedError)
                else 'couldn\'t find the delegation'
            ),
            _error(e),
        )
        return ZoneObservation(
            zone_name=zone_name,
            method=method,
            delegation_error=e,
            budget_exhausted=budget.exhausted,
        )

    servers = []
    nameserver_errors = {}
    parent_errors = {}
    too_many = (
        f'it wasn\'t asked, the zone has more than {MAX_NAMESERVERS} '
        'nameservers'
    )

    def look_at(ns_name, **kwargs):
        # what's at each of its addresses, and why there may be more of those
        #
        # the parent's glue and the nameserver's own addresses, resolvers may
        # use either
        addresses = list(delegation.glue.get(ns_name, []))
        try:
            budget.check()
            found = nameserver_addresses(zone_name, ns_name, method)
        except BudgetExhaustedError as e:
            found = Addresses([], e)
        addresses.extend(a for a in found.addresses if a not in addresses)
        error = None
        if found.error is not None:
            error = (
                f'couldn\'t look up all of its addresses: {_error(found.error)}'
            )
        elif not addresses:
            error = 'it has no addresses'
        # once the time has run out each is recorded as unchecked
        return [
            _probe(zone_name, ns_name, address, budget, **kwargs)
            for address in addresses
        ], error

    def add(ns_name, found, error):
        servers.extend(found)
        if error is not None:
            nameserver_errors[ns_name] = error

    # every nameserver that was asked by name, whatever for. Names compare
    # without regard to case.
    asked = {name: look_at(name) for name in delegation.nameservers}
    for name, (found, error) in asked.items():
        add(name, found, error)
    # When the delegation is shared, resolvers get the zone's own records from
    # the parent's servers that serve it, and may get another delegation from
    # the others.
    parent_names = list(delegation.parent_nameservers)
    mentioned = []
    for name in parent_names:
        if name not in asked:
            if len(asked) >= MAX_NAMESERVERS:
                parent_errors[name] = too_many
                continue
            asked[name] = look_at(name, in_parent=False, of_parent=True)
            if any(server.soa is not None for server in asked[name][0]):
                add(name, *asked[name])
        found, error = asked[name]
        for server in found:
            if server.soa is None:
                error = error or server.error
                continue
            # its own idea of what the parent's nameservers are
            others, addresses, why = _parent_ns(
                delegation.parent, server.address, budget
            )
            mentioned.extend(addresses.items())
            error = error or why
            parent_names.extend(n for n in others if n not in parent_names)
        if error is not None:
            parent_errors[name] = error
    for name, addresses in mentioned:
        known = {s.address for s in asked[name][0]} if name in asked else set()
        for address in addresses:
            if address not in known:
                parent_errors.setdefault(
                    name,
                    f'it wasn\'t asked at {address}, another server has it',
                )
    # nameservers in the zone's own NS records that the parent doesn't
    # delegate to, resolvers may use them too, and those in theirs
    added = {server.name for server in servers} | set(nameserver_errors)
    added.update(delegation.nameservers)
    while True:
        names = sorted(
            {
                rdata.target
                for server in servers
                if server.ns is not None
                for rdata in server.ns.rrset or []
            }
            - added
        )
        names, left = [], names
        for name in list(left):
            if name not in asked:
                if len(asked) >= MAX_NAMESERVERS:
                    continue
                asked[name] = look_at(name, in_parent=False)
            add(name, *asked[name])
            names.append(name)
            left.remove(name)
        if not names:
            break
        added.update(names)
    for name in left:
        nameserver_errors[name] = too_many
    return ZoneObservation(
        zone_name=zone_name,
        method=method,
        delegation=delegation,
        servers=tuple(servers),
        nameserver_errors=MappingProxyType(nameserver_errors),
        parent_errors=MappingProxyType(parent_errors),
        budget_exhausted=budget.exhausted,
    )
