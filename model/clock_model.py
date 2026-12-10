"""Revocation clock model (protocol spec §5).  Random clock histories vs relay revocation-store rules.
REVIVED = a revoked, still-valid grant delivered (hard failure, must be 0).
Variants: v110 (rules under test) and mutants m_nosync / m_rebase / m_nohwm / m_hwmwall / m_prune_settle / m_revoke_back
(each must produce REVIVED > 0, otherwise the model is not testing that rule).
Usage: python3 -I clock_model.py N variants days   |   python3 -I clock_model.py trace VAR SEED"""
import random, sys
from multiprocessing import Pool
DEBUG=False
MIN=60; H=3600; D=86400
GRANT_MAX=7*D; REV_LIFE=8*D; MARGIN=5*MIN; TICK=60
SETTLE_SHORT=10*MIN; SETTLE_LONG=8*D+5*MIN; GAP=24*H

class Relay:
    def __init__(s,var,disk): s.var=var; s.disk=disk; s.up=False
    def safe(s,T): return s.anchor[0]+(T-s.anchor[1])
    def start(s,T,wall,synced):
        s.up=True; s.mem=dict(s.disk['recs']); s.push=False; s.reject_new=True; s.state='WAITSYNC'
        s.anchor=(s.disk['hwm'] if s.disk['hwm'] is not None else wall,T)
        if synced or s.var=='m_nosync': s._begin(T,wall)
    def _begin(s,T,wall):
        hwm=s.disk['hwm']
        if hwm is None: s.disk['hwm']=wall; s.anchor=(wall,T); s.state='NORMAL'; s.push=True; s.reject_new=False; return
        if wall<hwm-MARGIN:
            s.state='BACK'; s.push=False; s.reject_new=(s.var!='m_revoke_back'); s.anchor=(hwm,T); return
        s.anchor=(max(wall,hwm),T); s.state='SETTLING'; s.push=True; s.reject_new=False
        s.settle_end=T+(SETTLE_LONG if wall>hwm+GAP else SETTLE_SHORT)
    def tick(s,T,wall,synced,rng):
        if not s.up: return
        if s.state=='WAITSYNC':
            if synced: s._begin(T,wall)
            return
        if s.state=='BACK':
            if wall>=s.disk['hwm']-MARGIN: s._begin(T,wall)
            return
        sn=s.safe(T); susp=abs(wall-sn)>MARGIN
        if s.state=='SETTLING':
            if susp:
                if s.var=='m_rebase' and wall>=s.disk['hwm']-MARGIN: s.anchor=(max(wall,s.disk['hwm']),T)
                s.settle_end=T+(SETTLE_LONG if s.settle_end-T>H else SETTLE_SHORT)   # continuous agreement restarts
            elif T>=s.settle_end: s.state='NORMAL'
            if s.var!='m_prune_settle': return
        if s.var=='m_hwmwall' and susp: s.disk['hwm']=max(s.disk['hwm'],wall)
        if susp and s.var!='m_prune_settle': return
        sn=s.safe(T)
        if not susp or s.var=='m_prune_settle': s.disk['hwm']=max(s.disk['hwm'],sn) if s.state=='NORMAL' else s.disk['hwm']
        for k,u in list(s.mem.items()):
            if u+MARGIN<=sn:
                if s.var=='m_nohwm':
                    s.disk['recs'].pop(k,None); s.mem.pop(k)
                    if rng.random()<0.5: s.up=False; return
                    s.disk['hwm']=max(s.disk['hwm'],sn)
                else:
                    s.disk['hwm']=max(s.disk['hwm'],sn); s.disk['recs'].pop(k,None); s.mem.pop(k)
    def revoke(s,T,key):
        if not s.up or s.reject_new: return None
        u=s.safe(T)+REV_LIFE; s.disk['recs'][key]=max(s.disk['recs'].get(key,0),u); s.mem[key]=s.disk['recs'][key]; return u
    def deliver(s,T,key,exp):
        if not s.up or not s.push: return False
        sn=s.safe(T)
        if key in s.mem and s.mem[key]>sn: return False
        return exp>max(sn,s.disk['hwm'])

def snap(r): return [r.state, bool(r.push), bool(r.reject_new), r.disk['hwm']]
def run(args, log=None, deliver_p=0.3):
    var,seed,days=args; rng=random.Random(seed)
    tk=[None]   # pending tick range [t0,count,off,synced,last_t]
    def flush():
        if tk[0]:
            t0,n,off_,sy,_=tk[0]; log.append(['ticks',t0,n,off_,sy,snap(r)]); tk[0]=None
    def log_tick(T_,off_,sy):
        if log is None: return
        if tk[0] and tk[0][2]==off_ and tk[0][3]==sy and T_==tk[0][4]+TICK: tk[0][1]+=1; tk[0][4]=T_
        else: flush(); tk[0]=[T_,1,off_,sy,T_]
    T=10*D; off=0; disk={'hwm':None,'recs':{}}; r=Relay(var,disk); r.start(T,T,True)
    if log is not None: log.append(['start',T,T,True,snap(r)])
    revoked={}; rev_n=0; viol=0; pushoff=0; end=T+days*D; fix_at=None; revert=None; LOG=[]
    nextev=T+rng.randint(60,6*H)
    def L(m): LOG.append(f'T={(T-10*D)/H:.2f}h off={off/H:.2f}h st={r.state} push={r.push} safe-T={(r.safe(T)-T)/H:.2f}h hwm-T={((r.disk["hwm"] or 0)-T)/H:.2f}h '+m)
    while T<end:
        T+=TICK
        if revert and T>=revert[0]: off=revert[1]; revert=None
        if fix_at and T>=fix_at: off=0; fix_at=None
        synced = fix_at is None          # kernel says clock synchronized once the boot error is corrected
        if T>=nextev:
            e=rng.random(); nextev=T+rng.randint(60,2*D); L('EVENT %.2f'%e)
            if e<0.30:                                   # wall jump later in life (NTP fault), maybe reverts
                j=rng.choice([60,3*MIN,10*MIN,H,20*H,3*D,400*D,-60,-3*MIN,-10*MIN,-H,-3*D,-400*D]); old=off; off+=j
                if rng.random()<0.6: revert=(T+rng.choice([30,200,2*H,D]),old)
            elif e<0.75:                                 # restart with downtime and a possibly wrong boot clock
                r.up=False; T+=rng.choice([0,120,H,10*H,2*D,10*D])
                err=rng.choice([0,0,20*H,400*D,-400*D,-3*D,-20*H,-2*D])      # RTC / fake-hwclock error before NTP
                if err and rng.random()<0.25:            # NTP fault: wrong clock that CLAIMS to be synced, fixed hours-days later
                    off=rng.choice([20*H,400*D,-400*D,-20*H]); revert=(T+rng.choice([H,10*H,D,3*D]),0); fix_at=None   # -2d/-3d 'synced' faults = documented residual, excluded
                elif err: off=err; fix_at=T+rng.choice([2*MIN,3*MIN,15*MIN,H]); revert=None
                synced = fix_at is None
                if log is not None: flush()
                r.start(T,T+off,synced)
                if log is not None: log.append(['start',T,T+off,synced,snap(r)])
            elif e<0.85: T+=rng.choice([H,D,3*D])         # suspend (CLOCK_BOOTTIME counts it)
            if T>end: break
        log_tick(T,off,synced)   # before the tick: a flush then snapshots the state after the previous batch
        r.tick(T,T+off,synced,rng)
        if not r.up and rng.random()<0.001:
            r.start(T,T+off,synced)
            if log is not None: flush(); log.append(['start',T,T+off,synced,snap(r)])
        if rng.random()<0.004 and rev_n<12:
            key=rev_n; rev_n+=1; u=r.revoke(T,key); L(f'REVOKE k={key} until-T={(u-T)/H if u else None}')
            if log is not None: flush(); log.append(['revoke',T,key,u,snap(r)])
            if u is not None: revoked[key]=T+rng.randint(H,GRANT_MAX)
        for key,exp in revoked.items():
            if rng.random()<deliver_p:
              ok=r.deliver(T,key,exp)
              if log is not None: flush(); log.append(['deliver',T,key,exp,ok,snap(r)])
              if ok and T<exp:
                viol+=1
                if viol==1 and DEBUG: L(f'VIOLATION k={key} exp-T={(exp-T)/H:.2f}h'); print('\n'.join(LOG[-14:]))
        if not r.push: pushoff+=TICK
    return (viol,pushoff)

if __name__=='__main__':
    if sys.argv[1]=='export':
        import json
        var,seed,out=sys.argv[2],int(sys.argv[3]),sys.argv[4]; days=int(sys.argv[5]) if len(sys.argv)>5 else 12
        lg=[]; res=run((var,seed,days),log=lg,deliver_p=0.02)
        json.dump({'variant':var,'seed':seed,'days':days,'violations':res[0],'pushoff_s':res[1],'ops':lg},open(out,'w'),separators=(',',':'))
        print(var,seed,len(lg),'ops',res); sys.exit()
    if sys.argv[1]=='trace':
        DEBUG=True; print(run((sys.argv[2],int(sys.argv[3]),12))); sys.exit()
    n=int(sys.argv[1]); vars_=sys.argv[2].split(','); days=int(sys.argv[3]) if len(sys.argv)>3 else 12
    with Pool() as p:
        for v in vars_:
            res=p.map(run,[(v,i,days) for i in range(n)],chunksize=20)
            bad=[i for i,(x,_) in enumerate(res) if x]; po=sorted(x for _,x in res)
            print(f'{v}: seqs={n} violating_seqs={len(bad)} total_viol={sum(x for x,_ in res)} first_bad={bad[:5]} pushoff_h p50={po[n//2]/H:.1f} p99={po[int(n*.99)]/H:.1f} max={po[-1]/H:.1f}',flush=True)
