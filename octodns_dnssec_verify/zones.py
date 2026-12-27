#
# Finds the zones in a config that have DNSSEC enabled, each on its own so that
# one that's misconfigured doesn't hide the others. Core only has a way to get
# all of their details at once. Like in lookup, what's used of its private API
# is marked with "core private:".
#

from copy import deepcopy


def _expand(manager):
    # Replaces dynamic zones with the ones that they stand for, in the manager's
    # config so that it's done once and not again for each zone. Returns those
    # for which that failed and why.
    zones = deepcopy(manager.config['zones'])
    dynamic = {
        name: zones.pop(name) for name in list(zones) if name.startswith('*')
    }
    failed = {}
    for name, config in dynamic.items():
        # one after the other like core does, the first one gets a zone
        zones[name] = config
        try:
            # core private: _preprocess_zones, changes what it's given
            manager._preprocess_zones(zones)
        except Exception as e:
            del zones[name]
            failed[name] = e
    manager.config['zones'] = zones
    return failed


def _may_be_enabled(zones, config):
    # Whether it's not plainly off, core says what's wrong with a config when
    # it's asked for the zone's details. An alias follows its source.
    if not isinstance(config, dict):
        return True
    if config.get('alias') and 'dnssec' not in config:
        config = zones.get(config['alias'])
        if not isinstance(config, dict):
            return False
    dnssec = config.get('dnssec')
    if isinstance(dnssec, dict):
        return bool(dnssec) and not (
            len(dnssec) == 1 and dnssec.get('enabled') is False
        )
    return dnssec is not None


def enabled_zones(manager):
    '''
    Find the zones whose details are to be looked up when none are named.

    This changes the manager's config, its dynamic zones are replaced with the
    ones that they stand for.

    :param manager: Has the config that the zones are in.
    :type manager: octodns.manager.Manager

    :return: The names of the zones that have DNSSEC enabled or a config that
             doesn't tell, in order. Their details have which of them do. Then
             the names of dynamic zones that it isn't known what they stand
             for, with what went wrong.
    :rtype: tuple[list[str], dict[str, Exception]]
    '''
    failed = _expand(manager)
    zones = manager.config['zones']
    return (
        sorted(n for n in zones if _may_be_enabled(zones, zones[n])),
        failed,
    )
