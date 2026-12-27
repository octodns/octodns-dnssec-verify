#
# A provider for the configs of tests, it has what it's given for each zone.
#

from logging import getLogger

from octodns.provider.base import BaseProvider


class DnssecProvider(BaseProvider):
    SUPPORTS_GEO = False
    SUPPORTS = {'A'}
    SUPPORTS_DNSSEC = True

    def __init__(self, id, state=None, keys=None, error=None):
        self.log = getLogger(f'DnssecProvider[{id}]')
        super().__init__(id)
        self.state = state or {}
        self.keys = keys or {}
        self.error = error or {}

    def _dnssec_state(self, zone):
        if zone.name in self.error:
            raise ValueError(self.error[zone.name])
        return self.state.get(zone.name, {'signing': zone.name in self.keys})

    def _dnssec_keys(self, zone):
        return self.keys.get(zone.name, [])


class PlainProvider(BaseProvider):
    '''
    One that can't sign zones.
    '''

    SUPPORTS_GEO = False
    SUPPORTS = {'A'}

    def __init__(self, id):
        self.log = getLogger(f'PlainProvider[{id}]')
        super().__init__(id)


class ListProvider(PlainProvider):
    '''
    One that says which zones there are.
    '''

    asked = []

    def __init__(self, id, zones):
        super().__init__(id)
        self.zones = zones

    def list_zones(self):
        self.asked.append(self.id)
        return self.zones
