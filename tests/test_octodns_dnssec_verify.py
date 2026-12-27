#
#
#

from unittest import TestCase

from octodns_dnssec_verify import __version__


class TestDnssecVerify(TestCase):
    def test_version(self):
        self.assertTrue(__version__)
