"""Post-runtime accounting: preserve mixed bounds, missing terms and real window."""
import json
from pathlib import Path
import sys
import consume


def finalize(root):
    result={'global_admitted':False,'limit':.05,'denominator_cpus':2,
            'definition':'two cores times unchanged first-to-last resource frame span',
            'post_runtime_upload_cpu_ns':None,'global_exact_cpu_ns':None}
    try:
        host=json.loads((root/'external-wait4.json').read_text())
        runtime=json.loads((root/'runtime-wait4.json').read_text())
        rows=consume.read_journal(root/'runtime/preerror-fixture.jsonl')
        frames=[r for r in rows if r['kind']=='resource']
        if len(frames)<2:raise consume.Rejected('resource observation window missing')
        start,end=frames[0]['monotonic_ns'],frames[-1]['monotonic_ns']
        if end<=start:raise consume.Rejected('resource window regressed')
        window=[r for r in rows if r['kind']in ('window_begin','window_end')]
        if [r['kind']for r in window]!=['window_begin','window_end']or not(window[0]['monotonic_ns']<=start<end<=window[1]['monotonic_ns']):
            raise consume.Rejected('resource frames escape original body')
        raw=runtime['wait4']
        if len({r['pid']for r in raw})!=len(raw)or not runtime['final_wait4']or not runtime['all_runtime_descendants_reaped']:
            raise consume.Rejected('runtime tree incomplete or duplicated')
        tree=sum(r['user_ns']+r['system_ns']for r in raw)
        if tree!=runtime['worker_tree_mixed_upper_ns']:raise consume.Rejected('runtime counter sum changed')
        upper=tree+runtime['owner_pre_postprocessing_mixed_upper_ns']
        lower_parts={}
        for role in ('keenproxy','sbserver'):
            snapshots=consume.read_journal(root/'runtime'/('preerror-'+role)/'gvisor.jsonl')
            selected=[r for r in snapshots if r.get('started_ns',-1)>=start and r.get('finished_ns',end+1)<=end]
            if len(selected)>=2:
                if len({(r['pid'],r['starttime'],r['tid'],r['namespace'])for r in selected})!=1:raise consume.Rejected('sampler thread generation changed')
                values=[r['thread_cpu_ns']for r in selected]
                if values!=sorted(values):raise consume.Rejected('sampler CPU regressed')
                lower_parts[role]=values[-1]-values[0]
        client=consume.read_journal(root/'runtime/preerror-client.jsonl')
        if client and client[0]['monotonic_ns']>=start and client[-1]['monotonic_ns']<=end and client[-1]['kind']=='terminal':
            lower_parts['native_client_scopes']=client[-1]['diagnostic_scopes_cpu_ns']
        lower=sum(lower_parts.values())if lower_parts else None
        budget=(end-start)*2*.05
        result.update(resource_started_ns=start,resource_finished_ns=end,resource_seconds=(end-start)/1e9,
                      budget_ns=budget,known_runtime_lower_components_ns=lower_parts,runtime_lower_bound_ns=lower,
                      runtime_container_mixed_upper_ns=upper,
                      host_command_tree_mixed_cpu_ns=host['command_tree_cpu_ns'],
                      host_owner_pre_postprocessing_cpu_ns=host['owner_pre_postprocessing_cpu_ns'],
                      nested_host_driver_receipts_not_added=True,
                      runtime_lower_proves_exceedance=lower is not None and lower>budget,
                      container_upper_fits=upper<=budget,
                      global_runtime_upper_ns=None,
                      missing=['host/container cross-domain disjointness not independently reconciled',
                               'global post-runtime finalization/upload bound'],
                      attribution='container bound includes genuine workload; upper exceedance does not prove observer exceedance',
                      post_stage_order='this finalizer and the subsequent upload start after the measured command exits')
    except (OSError,ValueError,KeyError,TypeError)as exc:result['missing_measurement']=str(exc)
    (root/'accounting.json').write_text(json.dumps(result,indent=2)+'\n')
    return result


if __name__=='__main__':finalize(Path(sys.argv[1]))
