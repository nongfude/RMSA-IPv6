import csv
from collections import Counter
import sys
from itertools import product
sys.path.insert(0, 'experiments')
from run_system_integration import run_one

with open('results/access_recovery_cache_fixed.csv', 'w', newline='') as output:
    writer = csv.writer(output)
    writer.writerow(('seed','fault','ddos','mode','old','new','first_arrival_ms','loss','control_ms','trace','qualified_backup','preparation_messages','drop_reasons'))
    for ddos, (seed, fault), mode in product((False,True), ((42,30.003),(43,40.010),(44,50.017)), ('reactive','preauth','active')):
        r = run_one('none',seed,int(fault)+2,'smoke',False,access_failure_sec=fault,
                    prepare_access=mode!='reactive', active_backup=mode=='active', access_ddos=ddos)
        h = next((h for h in r['handoffs'] if h['trigger']=='access_failure'), {})
        packets = [p for p in r['packet_records'] if fault<=p['time_sec']<fault+1]
        arrivals = [1000*(p['time_sec']-fault)+p['latency_ms'] for p in packets
                    if p['delivered'] and p['association_satellite']==h.get('new_ingress')]
        row = (seed,fault,ddos,mode,h.get('old_ingress'),h.get('new_ingress'),min(arrivals,default=None),
               sum(not p['delivered'] for p in packets),h.get('modeled_outage_ms'),r['sampled_packet_sha256'],r['qualified_access_candidate'],r['preparation_messages'],dict(Counter(p['drop_reason'] for p in packets if not p['delivered'])))
        writer.writerow(row)
        output.flush()
        print(row,flush=True)


