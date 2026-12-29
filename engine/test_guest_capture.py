import unittest

from check_guest_capture import verify


class GuestCaptureTests(unittest.TestCase):
    def test_both_engines_must_deliver(self):
        transcript = [
            "RUN xdp",
            "/test/reference single captured and inspected UDP on lo",
            "/test/native single captured and inspected UDP on lo",
            "/test/reference workers captured and inspected UDP on xdp-rx",
            "/test/native workers captured and inspected UDP on xdp-rx",
            "/test/reference single-override captured and inspected UDP on lo",
            "/test/native single-override captured and inspected UDP on lo",
            "/test/reference workers-override captured and inspected UDP on xdp-rx",
            "/test/native workers-override captured and inspected UDP on xdp-rx",
            "DONE xdp",
            "RUN nfq",
            "Replacement bytes verified on loopback",
            "autofp delivery, marks, actions and counters verified",
            "workers delivery, marks, actions and counters verified",
            "batch delivery, marks, actions and counters verified",
            "repeat delivery, marks, actions and counters verified",
            "route delivery, marks, actions and counters verified",
            "firewall delivery, marks, actions and counters verified",
            "dns-firewall delivery, marks, actions and counters verified",
            "Firewall reload and rollback verified",
            "DONE nfq",
        ]
        verify(transcript)
        for i, line in enumerate(transcript):
            with self.subTest(missing=line):
                with self.assertRaises(ValueError):
                    verify(transcript[:i] + ["SKIP"] + transcript[i + 1:])

        # Guard every extra marker when the AF_PACKET program was requested.
        with self.assertRaises(ValueError):
            verify(transcript, xdp_filter=True)
        filters = [
            "RUN xdp_filter",
            "AF_PACKET XDP lo default alerts and cleanup verified",
            "AF_PACKET XDP filter-rx soft alerts and cleanup verified",
            "AF_PACKET XDP filter-rx driver alerts and cleanup verified",
            "AF_PACKET XDP filter-rx redirect alerts and cleanup verified",
            "AF_PACKET XDP filter-rx redirect-default alerts and cleanup verified",
            "AF_PACKET XDP filter-rx redirect-one alerts and cleanup verified",
            "AF_PACKET XDP ownership verified",
            "DONE xdp_filter",
        ]
        verify(filters + transcript, xdp_filter=True)
        for i, line in enumerate(filters):
            with self.subTest(missing=line):
                with self.assertRaises(ValueError):
                    verify(filters[:i] + filters[i + 1:] + transcript, xdp_filter=True)
                with self.assertRaises(ValueError):
                    verify(filters[:i] + [line] + filters[i:] + transcript, xdp_filter=True)
