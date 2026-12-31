"""Derived link regressions; these doubles are never new kernel evidence."""
import copy
import unittest
from native_timeout_link import NativeTimeoutLink, anchor, key, resolve
from test_timeout_binding import example
from unittest.mock import patch


def fixture():
    begin, timeout, proofs, close = example()
    close.update(event='close',cid=0,eligible=False)
    timeout['at_ns']=29
    bank=dict(role='echo',process_id=8,timeout_binding_required=True,
              bound_callbacks=[begin,timeout],events=[timeout,close],closed=close.pop('held_retirements'),
              exact_bindings=list(proofs.values()),latest_attempted={'0':begin})
    ref=dict(id=key(timeout),**anchor(timeout))
    return dict(at=35/1e9,peer_port=2,operation='write',selected_ref=ref), bank


class NativeReference(unittest.TestCase):
    def test_valid_link_has_a_narrow_verdict_without_global_quality(self):
        native,bank=fixture()
        self.assertEqual(resolve(native,bank),(True,'exact-timeout-no-progress'))

    def test_last_active_never_substitutes_for_latest_attempt(self):
        native,bank=fixture();bank['last_active']=copy.deepcopy(bank['latest_attempted'])
        bank['latest_attempted']={}
        self.assertEqual(resolve(native,bank),(False,'native-latest-attempt'))

    def test_missing_ambiguous_stale_and_previous_objects(self):
        for name,reason in [('missing','missing-reference-object'),('ambiguous','ambiguous-reference-object'),
                            ('stale','timeout-chronology'),('previous','reference-tcp_ns')]:
            native,bank=fixture()
            if name=='missing':native['selected_ref']['id']='nt1:missing'
            elif name=='ambiguous':bank['bound_callbacks'].append(copy.deepcopy(bank['bound_callbacks'][1]))
            elif name=='stale':bank['exact_bindings'][1]['fresh']['at_ns']=0
            else:native['selected_ref']['id']=key(bank['bound_callbacks'][0])
            self.assertEqual(resolve(native,bank),(False,reason))

    def test_producer_binds_exact_attempt_and_consumes_once(self):
        native,bank=fixture();link=NativeTimeoutLink(bank['events'],bank['latest_attempted'])
        with patch('native_timeout_link.identity',return_value=(8,18)):
            link.bind(0,['127.0.0.1',2],'write')
        self.assertEqual(link.reference(['127.0.0.1',2],'write'),native['selected_ref'])
        self.assertIsNone(link.reference(['127.0.0.1',2],'write'))
        bank['latest_attempted']={};link=NativeTimeoutLink(bank['events'],bank['latest_attempted'])
        with patch('native_timeout_link.identity',return_value=(8,18)):
            with self.assertRaisesRegex(RuntimeError,'latest attempt'):link.bind(0,['127.0.0.1',2],'write')


if __name__=='__main__':unittest.main()
