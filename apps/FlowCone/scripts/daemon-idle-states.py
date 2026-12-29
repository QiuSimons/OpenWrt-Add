import json,os,signal,subprocess,sys,time
binary=sys.argv[1]
for state in ['missing','no-address','v4-only']:
    if state!='missing':
        subprocess.run(['ip','link','add','wan','type','dummy'],check=True)
        subprocess.run(['ip','link','set','wan','up'],check=True)
        if state=='v4-only': subprocess.run(['ip','addr','add','198.51.100.1/24','dev','wan'],check=True)
    with open('/tmp/flowcone-idle-'+state+'.log','w') as log:
        p=subprocess.Popen([binary,'-i','wan','--enable-v6','1','--manage-nft','0'],stdout=log,stderr=log)
        try:
            time.sleep(3)
            def sample():
                f=open('/proc/'+str(p.pid)+'/stat').read().split()
                st=dict(x.split(':',1) for x in open('/proc/'+str(p.pid)+'/status') if ':' in x)
                return [int(f[13])+int(f[14]),int(st['voluntary_ctxt_switches']),int(st['nonvoluntary_ctxt_switches'])]
            assert p.poll() is None
            a=sample(); time.sleep(15); b=sample(); assert p.poll() is None
            print(json.dumps(dict(state=state,seconds=15,clock_ticks=os.sysconf('SC_CLK_TCK'),delta=[y-x for x,y in zip(a,b)])),flush=True)
        finally:
            p.send_signal(signal.SIGTERM)
            try:p.wait(timeout=5)
            except subprocess.TimeoutExpired:p.kill();p.wait()
    if state!='missing': subprocess.run(['ip','link','del','wan'],check=True)
