"""Derived regression inputs; live timeout evidence is produced only in CI."""
import unittest
from active_binding import check_timeout_pair,check_timeout_bank


def example():
    held=[dict(owner_pid=8,fd=fd,purpose=purpose,path=f'/proc/8/task/18/{purpose}',device=1,inode=fd)
          for purpose,fd in [('schedstat',6),('stat',7)]]
    reg=dict(pid=8,tid=18,starttime=100,finished_ns=1,pidns='pid:[1]',netns='net:[2]',held=held)
    frontier=dict(complete=True,cid=0,op=3,local=['127.0.0.1',1],peer=['127.0.0.1',2],cookie=95,
        requested=57344,frontier=8192,tcp=dict(bytes_acked=4096,ack_upper=4096,snapshot_end_ns=3))
    def record(event,base):
        tcp=dict(state=1,state_after=1,cookie=95,bytes_acked=4096,ack_upper=4096,send_q=8192,
                 snapshot_begin_ns=base,snapshot_end_ns=base+1)
        active=dict(event=event,cid=0,op=3,tid=18,local=frontier['local'],peer=frontier['peer'],begin_ns=2,
            pending=True,action='write',eligible=True,at_ns=base+9,binding_id=event,tcp=tcp,write_frontier=frontier,
            task_identity=dict(pid=8,tid=18,starttime=100,fds=[6,7],binding_id=event),timeout_ns=base-1)
        fresh=dict(pid=8,tid=18,starttime=100,path='/proc/8/task/18/stat',at_ns=base+2,
            opened_ns=base+3,read_finished_ns=base+4,closed_ns=base+5,finished_ns=base+6,close_result=0)
        binding=dict(id=event,complete=True,producer_pid=8,cid=0,op=3,local=active['local'],peer=active['peer'],
            cookie=95,snapshot_begin_ns=base,snapshot_end_ns=base+1,registration=reg,held=held,
            fresh=fresh,registered=100,finished_ns=base+7,pidns=reg['pidns'],netns=reg['netns'])
        return active,binding
    begin,b=record('begin',2);timeout,t=record('timeout',20)
    close=dict(at_ns=50,held_retirements=[dict(pid=8,tid=18,starttime=100,fd=f,errno=9,at_ns=60)for f in [6,7]])
    return begin,timeout,{'begin':b,'timeout':t},close


class TimeoutBinding(unittest.TestCase):
    def test_same_operation_requires_two_independent_captures(self):
        self.assertEqual(check_timeout_pair(*example()),(True,'exact-timeout-no-progress'))

    def test_previous_operation_or_closed_missing_stale_capture_refused_independently(self):
        for change,expected in [('previous','pair-operation-op'),('closed','timeout-ineligible-socket'),
                                ('missing','missing-timeout-pair-field'),('stale','timeout-chronology')]:
            begin,timeout,bindings,close=example()
            if change=='previous':begin['op']=2
            elif change=='closed':timeout['tcp']['state']=7
            elif change=='missing':bindings.pop('timeout')
            else:bindings['timeout']['fresh']['at_ns']=0
            with self.subTest(change=change):
                self.assertEqual(check_timeout_pair(begin,timeout,bindings,close),(False,expected))

    def test_old_queue_ack_is_not_current_operation_ack(self):
        begin,timeout,bindings,close=example()
        timeout['tcp'].update(bytes_acked=5000,ack_upper=5000,send_q=3192)
        self.assertEqual(check_timeout_pair(begin,timeout,bindings,close),(True,'exact-timeout-old-queue-only'))

    def test_unknown_or_partial_bank_is_not_admitted(self):
        self.assertFalse(check_timeout_bank({}))


if __name__=='__main__':unittest.main()
