"""Revocation clock model (protocol spec §5).  Random clock histories vs relay revocation-store rules.
REVIVED = a revoked, still-valid grant delivered (hard failure, must be 0).
Variants: v110 (rules under test) and mutants m_nosync / m_rebase / m_nohwm / m_hwmwall / m_prune_settle / m_revoke_back
(each must produce REVIVED > 0, otherwise the model is not testing that rule).
Usage: python3 -I clock_model.py N variants days   |   python3 -I clock_model.py trace VAR SEED"""
I64_MAX=2**63-1   # the relay stores times as i64 milliseconds; the model counts seconds, so its bound is I64_MAX//1000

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
            s.state='BACK'; s.push=False; s.reject_new=(s.var!='m_revoke_back'); s.anchor=((hwm if s.var=='m_lower' else max(hwm,s.safe(T))),T); return
        prev=s.safe(T)
        s.anchor=(max(wall,hwm) if s.var=='m_lower' else max(wall,hwm,prev),T); s.state='SETTLING'; s.push=True; s.reject_new=False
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
        if susp and s.var!='m_prune_settle':
            # R11-M1: while the wall is suspect the relay keeps its safe_now; that high-water is made durable so a restart cannot fall back to an older hwm
            if s.state=='NORMAL' and s.var!='m_nosuspect_hwm': s.disk['hwm']=max(s.disk['hwm'],s.safe(T))
            return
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
        sn=s.safe(T); old=s.disk['recs'].get(key)
        if old is not None and old>sn: return old    # spec §5 R6-M2: a live key is answered at once - no disk write, expiry not extended
        if sn>I64_MAX//1000-REV_LIFE: return None                  # an expiry that does not fit is refused (fail closed), never wrapped
        u=sn+REV_LIFE; s.disk['recs'][key]=u; s.mem[key]=u; return u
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
    T=10*D; lag=0; taint=False; resid=0; i4=0; prev_sn=None; off=0; disk={'hwm':None,'recs':{}}; r=Relay(var,disk); r.start(T,T,True)  # lag=0 here
    if log is not None: log.append(['start',T,T,True,snap(r)])
    revoked={}; rev_n=0; viol=0; viol2=0; plain={}; plain_n=0; pushoff=0; end=T+days*D; fix_at=None; revert=None; LOG=[]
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
                    taint=True; off=rng.choice([20*H,400*D,-400*D,-20*H]); revert=(T+rng.choice([H,10*H,D,3*D]),0); fix_at=None   # -2d/-3d 'synced' faults = documented residual, excluded
                elif err: off=err; fix_at=T+rng.choice([2*MIN,3*MIN,15*MIN,H]); revert=None
                synced = fix_at is None
                if synced and abs(off)>MARGIN and (disk['hwm'] is None or T+off>=disk['hwm']-MARGIN): taint=True      # boot with a wrong wall that claims synced AND is adopted = documented residual
                if log is not None: flush()
                r.start(T-lag,T+off,synced); prev_sn=None
                if log is not None: log.append(['start',T-lag,T+off,synced,snap(r)])
            elif e<0.85: T+=rng.choice([H,D,3*D])         # suspend (CLOCK_BOOTTIME counts it)
            elif e<0.88:                                  # VM pause: true time moves, the guest monotonic clock does not (documented residual)
                pz=rng.choice([H,10*H,D,3*D]); T+=pz; lag+=pz; taint=True
            if T>end: break
        log_tick(T-lag,off+lag,synced)   # before the tick: a flush then snapshots the state after the previous batch
        if r.up and r.state in ('WAITSYNC','BACK') and synced and abs(off)>MARGIN and T+off>=disk['hwm']-MARGIN: taint=True   # adopting a wrong-but-'synced' wall clock = documented residual
        r.tick(T-lag,T+off,synced,rng)
        if r.up:                                     # I4: safe_now never decreases inside one process
            sn_=r.safe(T-lag)
            if prev_sn is not None and sn_<prev_sn: i4+=1
            prev_sn=sn_
        if not r.up and rng.random()<0.001:
            r.start(T-lag,T+off,synced); prev_sn=None
            if log is not None: flush(); log.append(['start',T-lag,T+off,synced,snap(r)])
        if rng.random()<0.004 and rev_n<12:
            if rev_n>0 and rng.random()<0.3: key=rng.randrange(rev_n)      # a repeated key: a live one is answered with its stored expiry and nothing is written
            else: key=rev_n; rev_n+=1
            u=r.revoke(T-lag,key); L(f'REVOKE k={key} until-T={(u-T)/H if u else None}')
            if log is not None: flush(); log.append(['revoke',T-lag,key,u,snap(r)])
            if u is not None and key not in revoked: revoked[key]=T+rng.randint(H,GRANT_MAX)
        if rng.random()<0.004 and plain_n<12:
            plain[1000+plain_n]=T+rng.randint(H,GRANT_MAX); plain_n+=1
        for key,exp in plain.items():        # never revoked: must not be delivered once really expired (T = true time)
            if rng.random()<deliver_p:
                ok=r.deliver(T-lag,key,exp)
                if log is not None: flush(); log.append(['deliver',T-lag,key,exp,ok,snap(r)])
                if ok and T>=exp+MARGIN:      # the 5-minute clock tolerance is part of the rule, not a violation
                    if taint: resid+=1
                    else: viol2+=1
        for key,exp in revoked.items():
            if rng.random()<deliver_p:
              ok=r.deliver(T-lag,key,exp)
              if log is not None: flush(); log.append(['deliver',T-lag,key,exp,ok,snap(r)])
              if ok and T<exp:
                if taint: resid+=1
                else: viol+=1
                if not taint: pass
                if viol==1 and DEBUG and not taint: L(f'VIOLATION k={key} exp-T={(exp-T)/H:.2f}h'); print('\n'.join(LOG[-14:]))
        if not r.push: pushoff+=TICK
    return (viol,pushoff,viol2,resid,i4)

if __name__=='__main__':
    if sys.argv[1]=='export':
        import json
        var,seed,out=sys.argv[2],int(sys.argv[3]),sys.argv[4]; days=int(sys.argv[5]) if len(sys.argv)>5 else 12
        lg=[]; res=run((var,seed,days),log=lg,deliver_p=0.02)
        json.dump({'variant':var,'seed':seed,'days':days,'violations':res[0],'expired_accepted':res[2],'residual':res[3],'i4_decreases':res[4],'pushoff_s':res[1],'ops':lg},open(out,'w'),separators=(',',':'))
        print(var,seed,len(lg),'ops',res); sys.exit()
    if sys.argv[1]=='trace':
        DEBUG=True; print(run((sys.argv[2],int(sys.argv[3]),12))); sys.exit()
    n=int(sys.argv[1]); vars_=sys.argv[2].split(','); days=int(sys.argv[3]) if len(sys.argv)>3 else 12
    with Pool() as p:
        for v in vars_:
            res=p.map(run,[(v,i,days) for i in range(n)],chunksize=20)
            bad=[i for i,r_ in enumerate(res) if r_[0] or r_[2] or r_[4]]; po=sorted(r_[1] for r_ in res)
            print(f'{v}: seqs={n} violating_seqs={len(bad)} revived={sum(r_[0] for r_ in res)} expired_accepted={sum(r_[2] for r_ in res)} i4_decreases={sum(r_[4] for r_ in res)} documented_residual_events={sum(r_[3] for r_ in res)} first_bad={bad[:5]} pushoff_h p50={po[n//2]/H:.1f} p99={po[int(n*.99)]/H:.1f} max={po[-1]/H:.1f}',flush=True)
