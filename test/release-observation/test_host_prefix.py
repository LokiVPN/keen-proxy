"""Prefix accounting rejects overlap and identity changes without imputing CPU."""
import copy
import os
from pathlib import Path
import unittest

from host_prefix_probe import prefix_bound
from host_registration import checked_container,resolve


class PrefixContracts(unittest.TestCase):
    def test_complete_prefix_is_a_subset_not_the_inclusive_host_receipt(self):
        rows=[dict(role=role,host_pid=i+20,guest_pid=i+1,started_ns=110+i*20,finished_ns=120+i*20,cpu_ns=2)
              for i,role in enumerate(('resources','echo','client'))]
        value=dict(pid=11,source_hashes={'code':'checked'},registrations=rows,initial_cpu_ns=10,
            initial_end_ns=100,lower_bound_ns=16,self_at_finish_ns=30,queries=[
                dict(path='/containers/json?filters=owned',started_ns=111,finished_ns=113),
                dict(path='/containers/owned/json',started_ns=114,finished_ns=116)])
        manager=dict(pid=11,receipt=dict(at_ns=200));external=dict(inclusive_cpu_ns=100)
        mappings={x['role']:dict(host_pid=x['host_pid'],guest_pid=x['guest_pid'])for x in rows}
        self.assertEqual(prefix_bound(value,manager,external,mappings,{'code':'checked'}),16)
        for name in ('overlap','pid','missing','cpu','version'):
            broken=copy.deepcopy(value)
            if name=='overlap':broken['registrations'][1]['started_ns']=119
            elif name=='pid':broken['registrations'][0]['host_pid']=999
            elif name=='missing':broken['registrations'].pop()
            elif name=='cpu':broken['lower_bound_ns']=99
            else:broken['source_hashes']={}
            with self.subTest(name=name),self.assertRaises(RuntimeError):
                prefix_bound(broken,manager,external,mappings,{'code':'checked'})

    def test_role_mapping_requires_actual_process_namespace_and_argv(self):
        pid=os.getpid();root=Path(f'/proc/{pid}')
        request=dict(pid=pid,stat=(root/'stat').read_text(),pidns=os.readlink(root/'ns/pid'),
            netns=os.readlink(root/'ns/net'),argv=[s.decode()for s in(root/'cmdline').read_bytes().split(b'\0')[:-1]])
        self.assertEqual(resolve(request,dict(State=dict(Pid=pid)))['host_pid'],pid)
        for field,value in [('pidns','pid:[0]'),('netns','net:[0]'),('argv',['unowned'])]:
            wrong=dict(request,**{field:value})
            with self.subTest(field=field),self.assertRaises(RuntimeError):resolve(wrong,dict(State=dict(Pid=pid)))

    def test_container_lookup_cannot_admit_ambiguous_or_unlabelled_mount(self):
        control=Path('/owned/synthetic')
        meta=dict(Mounts=[dict(Source=str(control),Destination='/observer-control')],
                  Config=dict(Labels={'keenproxy.memory.owner':'synthetic'}))
        self.assertEqual(checked_container(control,[meta]),meta)
        for values in [[],[meta,meta],[dict(meta,Config=dict(Labels={}))]]:
            with self.assertRaises(RuntimeError):checked_container(control,values)


if __name__=='__main__':unittest.main()
