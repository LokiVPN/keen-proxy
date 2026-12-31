"""Conservative byte attribution for a sole synthetic socket writer.

ACK+SIOCOUTQ is bracketed by two TCP_INFO reads. Completed sendall lengths
anchor later operations independently; counter races remain intervals.
No payload, retransmission guess or post-close row can establish attribution.
"""


def valid(tcp):
    return (tcp.get('state') == tcp.get('state_after') == 1 and
            type(tcp.get('cookie')) is int and tcp['cookie'] > 0 and
            all(type(tcp.get(k)) is int and tcp[k] >= 0 for k in
                ('bytes_acked', 'ack_upper', 'send_q', 'snapshot_begin_ns', 'snapshot_end_ns')) and
            tcp['bytes_acked'] <= tcp['ack_upper'] and
            tcp['snapshot_begin_ns'] <= tcp['snapshot_end_ns'])


def begin_write(tcp, written, origin, cid, op, local, peer, requested, ledger_complete):
    """Bind the next payload interval to cookie, operation and prior accepted bytes."""
    result=dict(cid=cid, op=op, local=local, peer=peer, cookie=tcp.get('cookie'),
                requested=requested, prior_completed_bytes=written, origin=origin,
                payload_interval=[written, written+requested] if type(requested) is int else None,
                tcp={k:tcp.get(k) for k in ('bytes_acked','ack_upper','snapshot_end_ns')},
                complete=False, frontier=None)
    if not ledger_complete or not valid(tcp) or type(requested) is not int or requested <= 0:
        return result
    low=tcp['bytes_acked']+tcp['send_q'];high=tcp['ack_upper']+tcp['send_q']
    result['kernel_frontier_bounds']=[low, high]
    if origin is None and written == 0 and low == high:
        origin=low
    if origin is not None and low <= origin+written <= high:
        result.update(origin=origin, frontier=origin+written, complete=True)
    return result


def classify(begin, tcp, cid, op, local, peer, stable):
    """Only classify facts valid for this still-open operation and bounded reads."""
    result=dict(kind='insufficient-data', accepted_exact=None)
    identity=dict(cid=cid, op=op, local=local, peer=peer, cookie=tcp.get('cookie'))
    if (not begin.get('complete') or not stable or not valid(tcp) or
            any(begin.get(k) != value for k,value in identity.items())):
        return result
    first=begin['tcp'];frontier=begin['frontier'];requested=begin['requested']
    if (tcp['snapshot_begin_ns'] < first['snapshot_end_ns'] or
            tcp['bytes_acked'] < first['bytes_acked'] or
            tcp['ack_upper']+tcp['send_q'] < frontier or
            tcp['bytes_acked']+tcp['send_q'] > frontier+requested or
            tcp['ack_upper'] > frontier+requested):
        return result
    accepted=[max(0, tcp['bytes_acked']+tcp['send_q']-frontier),
              min(requested, tcp['ack_upper']+tcp['send_q']-frontier)]
    current=[max(0, tcp['bytes_acked']-frontier), max(0, tcp['ack_upper']-frontier)]
    result.update(accepted_bounds=accepted, current_acked_bounds=current,
                  accepted_exact=accepted[0] if accepted[0] == accepted[1] else None)
    if tcp['bytes_acked'] > frontier:
        result['kind']='current-write-acked'
    elif tcp['bytes_acked'] == tcp['ack_upper'] == first['bytes_acked'] == first['ack_upper']:
        result['kind']='no-progress'
    elif tcp['bytes_acked'] > first['ack_upper'] and tcp['ack_upper'] <= frontier:
        result['kind']='old-queue-only'
    return result
