#
# Has core look up the zones to check. When that fails for one of them it fails
# for all, so then each one is looked up on its own, with core's own functions
# for each step. Like in lookup, what's used of its private API is marked with
# "core private:".
#

from contextlib import contextmanager
from copy import deepcopy
from inspect import getattr_static
from logging import getLogger
from types import SimpleNamespace

from octodns.idna import IdnaError, idna_encode

from . import texts
from .explain import escaped, quoted

log = getLogger('DnssecVerify')

# there's no such attribute, one can be None
_MISSING = object()
# what's quoted, everything else is only escaped
_QUOTED = {'name', 'provider', 'source'}


class ZoneError(Exception):
    '''
    A zone can't be checked, with a text for users. As a string it's as is, for
    logs, which are escaped as a whole.

    :param template: One of the texts.
    :type template: str
    :param values: What's filled in.
    :type values: dict
    '''

    def __init__(self, template, **values):
        super().__init__(
            template.format(
                **{
                    key: f'"{value}"' if key in _QUOTED else value
                    for key, value in values.items()
                }
            )
        )
        #: The text to show, with everything in it escaped once.
        self.text = template.format(
            **{
                key: (quoted if key in _QUOTED else escaped)(value)
                for key, value in values.items()
            }
        )


def _message(e):
    # in one line, some have several
    return ' '.join(str(e).split())


def _once(list_zones):
    # It's asked when it's first needed, and what it said then is what it says.
    found = []

    def ret():
        if not found:
            try:
                found.append((list(list_zones()), None))
            except Exception as e:
                found.append((None, e))
        ((names, error),) = found
        if error is not None:
            raise error
        return names

    return ret


def _remember(provider):
    # Makes a provider say the same zones each time, and returns what undoes
    # that, None when it isn't done. It's only done where that leaves it exactly
    # as it was. Not with a property or a slot: with a setter there can be
    # more behind it than what it returns.
    attribute = getattr_static(type(provider), 'list_zones', None)
    if hasattr(attribute, '__set__'):
        return None
    attributes = vars(provider)
    # looking for it can already set it
    before = attributes.get('list_zones', _MISSING)
    if not hasattr(provider, 'list_zones'):
        return None
    attributes['list_zones'] = _once(provider.list_zones)

    def undo():
        if before is _MISSING:
            del attributes['list_zones']
        else:
            attributes['list_zones'] = before

    return undo


@contextmanager
def _listed_once(manager):
    # What a source has can change any time. Within a run every lookup has to
    # see the same zones, or one that was there at first is left out without a
    # word. Core asks the provider each time, so that has to remember it. One
    # where that can't be done is asked by core and, when that fails, once more
    # by _expand. What it says can differ between those two, there's no way to
    # know what it told core.
    undos = []
    try:
        for id, provider in manager.providers.items():
            try:
                undo = _remember(provider)
            except Exception:
                # one without any attributes of its own, or with one that
                # fails, which core then finds too
                log.debug('_listed_once: %s refused', id, exc_info=True)
                continue
            if undo is not None:
                undos.append(undo)
        yield
    finally:
        # the last one first, a provider can be there twice
        for undo in reversed(undos):
            undo()


class _Listed(object):
    # A source without the names that can't be a zone's, core would fail for
    # all of its zones. Those are kept apart. It says the same each time, also
    # when the source doesn't.

    def __init__(self, source):
        self.id = source.id
        # the names and what's wrong with them, by the names or, for ones that
        # aren't text, by the source, which object it is and what it's told as.
        # Others can be told as the same, and None is the same for all sources.
        self.invalid = {}
        self._source = source
        if hasattr(source, 'list_zones'):
            # core looks for it
            self.list_zones = _once(self._list_zones)

    def _list_zones(self):
        ret = []
        for name in self._source.list_zones():
            try:
                self._check(name)
            except (IdnaError, ZoneError) as e:
                key = name
                if not isinstance(name, str):
                    key = id(self), id(name), self._label(name)
                self.invalid[key] = name, e
            else:
                ret.append(name)
        return ret

    def _label(self, name):
        return f'{name!r} ({type(name).__name__})'

    def _check(self, name):
        if name == '':
            raise ZoneError(texts.LISTED_NAMELESS, source=self.id)
        if not isinstance(name, str):
            raise ZoneError(
                texts.LISTED_NOT_TEXT, source=self.id, value=self._label(name)
            )
        # core would take one with a * for a dynamic zone
        if name.startswith('*'):
            raise ZoneError(texts.LISTED_INVALID, source=self.id, name=name)
        idna_encode(name)


def _expand(manager):
    # The zones with the ones that dynamic zones stand for in place of those,
    # what went wrong by the names of what it did for, or by the keys that
    # _Listed has for ones that aren't text, and the first dynamic zone that it
    # did for, if any. The config is left as it is.
    #
    # A zone belongs to the first dynamic zone that's for it. So once it isn't
    # known which zones one is for, the later ones can't be expanded either:
    # they'd get zones that aren't theirs, with the wrong targets.
    zones = deepcopy(manager.config['zones'])
    failed = {}
    if '' in zones:
        # core fails for all zones when there's one
        del zones['']
        failed[''] = ZoneError(texts.CONFIG_NAMELESS)
    dynamic = {
        name: zones.pop(name) for name in list(zones) if name.startswith('*')
    }
    first = None
    # each source once, a zone would get a later one's config when it's listed
    # for that one and wasn't before
    listed = {}
    for name, config in dynamic.items():
        if first is not None:
            failed[name] = ZoneError(
                texts.NOT_EXPANDED, dynamic=first, error=_message(failed[first])
            )
            continue
        # One after the other like core does. That takes the rule out of the
        # config, also for a later one that has the same with a YAML anchor.
        rule = deepcopy(config)
        zones[name] = config
        try:
            sources = []
            # core private: _get_sources
            for source in manager._get_sources(name, config, None):
                if id(source) not in listed:
                    listed[id(source)] = _Listed(source)
                sources.append(listed[id(source)])
            # core private: _preprocess_zones, changes what it's given
            manager._preprocess_zones(zones, sources=sources)
        except Exception as e:
            del zones[name]
            failed[name] = e
            first = name
            continue
        for source in sources:
            for key, (invalid, e) in source.invalid.items():
                if not isinstance(invalid, str):
                    # core fails for one of these whichever ones it's for
                    failed.setdefault(key, e)
                    continue
                # whether it would have been one of this one's
                only = SimpleNamespace(
                    id=source.id, list_zones=lambda name=invalid: [name]
                )
                # core private: _preprocess_zones, the dynamic zone's name can
                # be anything that isn't the one that's listed
                if manager._preprocess_zones(
                    {f'*{invalid}': deepcopy(rule)}, sources=[only]
                ):
                    failed.setdefault(invalid, e)
    return zones, failed, first


def _may_be_enabled(manager, name, config):
    try:
        # core private: _zone_dnssec_config, an alias has its source's
        dnssec = manager._zone_dnssec_config(name, config)
    except Exception:
        # core says what's wrong when it's asked for the zone's details
        return True
    return bool(dnssec) and dnssec.get('enabled') is True


def _not_found(name, zones, unknown):
    # What's wrong when a zone, or the source of an alias zone, isn't there and
    # may be one that a dynamic zone stands for. None when that isn't it, core
    # knows about everything else.
    if unknown is None:
        return None
    dynamic, error = unknown
    text = texts.NOT_FOUND
    try:
        if name in zones:
            name = zones[name].get('alias')
            text = texts.SOURCE_NOT_FOUND
            if not name or name in zones:
                return None
    except Exception:
        # core has something to say about that
        return None
    return ZoneError(text, zone=name, dynamic=dynamic, error=_message(error))


def _not_taken(label, taken):
    # each result needs a name of its own
    i = 1
    name = label
    while name in taken:
        i += 1
        name = f'{label} ({i})'
    return name


def each_zone_details(manager, names=()):
    '''
    The same as :func:`zone_details` for zones that core can't look up all at
    once. What's wrong with one doesn't keep it from finding the others. It
    takes a while for many zones, core goes through all of them for each one.
    A source is asked for its zones once.

    :param manager: Has the config that the zones are in.
    :type manager: octodns.manager.Manager
    :param names: See :func:`zone_details`.
    :type names: collection of str

    :rtype: list[tuple[str, dict or None, Exception or None]]
    '''
    configured = manager.config['zones']
    zones, failed, first = _expand(manager)
    unknown = None if first is None else (first, failed[first])
    ret = []
    # core looks up an alias's source in there, it's put back below
    manager.config['zones'] = zones
    try:
        selected = names or sorted(
            name
            for name in zones
            if _not_found(name, zones, unknown)
            or _may_be_enabled(manager, name, zones[name])
        )
        for name in selected:
            error = _not_found(name, zones, unknown)
            details = None
            if error is None:
                try:
                    ((name, details),) = manager.dnssec_details([name]).items()
                except Exception as e:
                    error = e
            # it can be named in more than one way
            if name not in {found for found, _, _ in ret}:
                ret.append((name, details, error))
    finally:
        manager.config['zones'] = configured
    if not names:
        # none that failed is in there, core has no config with such a name
        taken = {*failed, *(name for name, _, _ in ret)}
        for key, e in failed.items():
            name = key
            if not isinstance(key, str):
                _, _, label = key
                name = _not_taken(label, taken)
                taken.add(name)
            ret.append((name, None, e))
    return ret


def zone_details(manager, names=()):
    '''
    Look up what the providers of zones say about their keys.

    :param manager: Has the config that the zones are in.
    :type manager: octodns.manager.Manager
    :param names: The names of the zones, all that have ``dnssec.enabled`` set
                  to true when empty.
    :type names: collection of str

    :return: Each zone's name, its entry in what
             :meth:`octodns.manager.Manager.dnssec_details` returns, and what
             went wrong when there's none. That can also be for a dynamic zone
             that it isn't known what it stands for.
    :rtype: list[tuple[str, dict or None, Exception or None]]
    '''
    with _listed_once(manager):
        try:
            # nothing but core as long as it has no problem
            found = manager.dnssec_details(*([names] if names else []))
        except Exception:
            log.debug('zone_details: failed, trying each zone', exc_info=True)
            return each_zone_details(manager, names)
    return [(name, details, None) for name, details in found.items()]
