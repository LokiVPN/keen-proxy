"""Reject a cheaper prefix when its runtime or required imports changed."""
import copy
import unittest

from host_prefix_nosite_probe import equivalent_runtime,comparison


def runtime(nosite):
    return dict(executable='/python',executable_sha256='same',version='same',prefix='/usr',base_prefix='/usr',
        uid=0,gid=0,environment={'LANG':'C'},flags={'no_site':int(nosite),'safe_path':False},
        argv=['/python','-B']+(['-S']if nosite else[])+['/prefix.py','/trial'],
        path=['/code','/stdlib']+([]if nosite else['/site-packages']),
        modules={'os':{'origin':'frozen'},'required':{'origin':'/stdlib/required.py','sha256':'same'},
                 **({}if nosite else{'site':{'origin':'frozen'}})})


class NoSiteContracts(unittest.TestCase):
    def test_launch_only_difference_can_be_admitted(self):
        a,b=runtime(False),runtime(True)
        self.assertEqual(equivalent_runtime(a,b)['site_only_modules'],['site'])
        for name in ('dependency','binary','environment','flag','customization','path','argv'):
            changed=copy.deepcopy(b)
            if name=='dependency':changed['modules']['required']['sha256']='other'
            elif name=='binary':changed['executable_sha256']='other'
            elif name=='environment':changed['environment']['LANG']='other'
            elif name=='flag':changed['flags']['safe_path']=True
            elif name=='customization':changed['modules']['sitecustomize']={'origin':'/custom.py'}
            elif name=='path':changed['path'].append('/unknown')
            else:changed['argv'].insert(1,'-I')
            with self.subTest(name=name),self.assertRaises(RuntimeError):equivalent_runtime(a,changed)

    def test_actual_budget_is_recomputed_not_borrowed_from_reference(self):
        a=dict(full_cpu_ns=100,full_host_cpu_ns=40,retained_ns=30,budget_cpu_ns=50,prefix_lower_bound_ns=25)
        b=dict(full_cpu_ns=90,full_host_cpu_ns=32,retained_ns=35,budget_cpu_ns=60,prefix_lower_bound_ns=20)
        result=comparison(a,b)
        self.assertEqual(result['full_cpu_saved_ns'],10)
        self.assertEqual(result['full_host_cpu_saved_ns'],8)
        self.assertEqual(result['baseline_actual_margin_ns'],-5)
        self.assertEqual(result['nosite_actual_margin_ns'],5)
        self.assertEqual(result['nosite_same_baseline_window_margin_ns'],-5)


if __name__=='__main__':unittest.main()
