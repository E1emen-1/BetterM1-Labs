"""Build the f2 admission probe, or decode a physical report."""
import json
from pathlib import Path
import secrets
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / d) for d in ('irq_window', 'cdc_physical', 'usb_gate')]
import window
from gate import PLUG, UNPLUG, OLD, MODE, DELAY, VIEW

ERRORS = ('ok','entry mismatch','mode active','delay','text conflict',
          'pre heartbeat','plug timeout','link changed','post heartbeat',
          'hook changed','tick or CPSR')


def decode(meta,data):
    w=struct.unpack('<128I',data)
    tag=meta['tag']
    if (meta['profile']!='hosted' or not tag or sum(w)&0xffffffff or
            w[:5]!=(0x54414644,1,0,0,tag) or w[16:20]!=(meta['crc'],meta['size'],0,3) or
            w[24:30]!=(0,meta['size'],0,2,0x015e4000,2) or
            w[31:36]!=(0,0x32475845,1,0x454c4601,1)):
        raise ValueError('host status, checksum or binding')
    g=w[64:124]
    if (g[:3]!=(0x31475355,tag,0x415f4000) or g[16]!=0x31444855 or
            g[12]>=len(ERRORS) or g[13]>2000 or g[18]>100 or g[8]>1 or g[14]>1 or
            (g[12] in (1,5)) == bool(g[8])):
        raise ValueError('diagnostic layout')
    def beat(i):
        t,rc,ack,seen,waits=g[i:i+5]
        if seen>1 or waits>200 or (rc and seen):
            raise ValueError('invalid callback')
        return dict(post_rc=rc,ack=bool(seen),waits=waits,
                    observed_ticks=(ack-t)&0xffffffff if seen else None)
    def snap(i):
        t,mode,ctrl,count,clock,new,old,cpsr=g[i:i+8]
        return dict(tick=t,mode=mode,control=hex(ctrl),counter=count,clock=hex(clock),
                    clock_bit6=bool(clock&64),photo=[new,old],cpsr=hex(cpsr))
    pre,post=beat(24),beat(29)
    snapshots=[snap(i) for i in (34,42,50)]
    restored=g[10:12]==(OLD,OLD) and g[15]==19
    if not g[12] and not (g[8] and not g[3] and g[4:6]==(OLD,OLD) and
            g[6:8]==(1,0) and not g[9] and restored and g[14] and g[18]==100 and
            not g[20] and g[21]==31 and pre['ack'] and post['ack'] and g[50]!=g[42] and
            all(not s['mode'] and s['cpsr']=='0x13' for s in snapshots)):
        raise ValueError('inconsistent success')
    return dict(tag=hex(tag),diagnostic=ERRORS[g[12]],plugs=g[6],unplugs=g[7],
                restored=restored,pre=pre,post=post,snapshots=snapshots,
                wait_calls=g[13],post_delays=g[18],cdc_authorized=False)


def verify(pair,out,body,symbols,test,meta):
    import check_lab2d_storage as base
    from unicorn.arm_const import UC_ARM_REG_CPSR
    original,oem=pair.run,base.OEM
    base.OEM=tuple(a for a in oem if a!=DELAY)
    scenario_name='normal'
    def run(*args,setup,**kw):
        case=args[2]
        def exercise(scenario):
            def init(m,released):
                setup(m,released)
                posts=[]
                def post(fn,arg,size):
                    if not pair.BASE <= fn < pair.BASE+4096: return None
                    posts.append(fn)
                    if len(posts)==1 and scenario=='reject': return 1
                    if len(posts)==2 and scenario=='lost': return 0
                    return None
                m.post_override=post
                for a in (PLUG,UNPLUG):
                    m.load(a,struct.pack('<I',OLD))
                    m.load(VIEW+a,struct.pack('<I',0 if scenario=='wrong' and a==PLUG else OLD))
                m.load(0x415ca5b4,bytes(4))
                m.load(DELAY,bytes(4))
                m.cpu.mmio_map(0x300b0000,4096,lambda *a: 0x08,None,None,None)
                calls=0
                def delay(cpu,addr,size,arg):
                    nonlocal calls
                    assert released() and m.r[0] in (1,10) and cpu.reg_read(UC_ARM_REG_CPSR)&255==19
                    calls+=1
                    if scenario!='frozen': m.w32(0x415ca5b4,calls*10)
                    m.r[0]=int(scenario=='delay')
                    if calls==3 and scenario!='timeout':
                        cpu.mem_write(PLUG,bytes(cpu.mem_read(VIEW+PLUG,4)))
                        m.pc=PLUG
                    elif calls==5 and scenario=='unplug':
                        cpu.mem_write(UNPLUG,bytes(cpu.mem_read(VIEW+UNPLUG,4)))
                        m.pc=UNPLUG
                    else: m.pc=m.r[14]
                m.cpu.hook_add(pair.UC_HOOK_CODE,delay,begin=DELAY,end=DELAY)
            return original(*args,setup=init,**kw)
        data=exercise(scenario_name)
        if case in ('normal','mbr'):
            result=decode(meta,data)
            if scenario_name!='normal':
                assert result['diagnostic']=={'wrong':'entry mismatch','delay':'delay','frozen':'tick or CPSR',
                    'unplug':'link changed','timeout':'plug timeout',
                    'reject':'pre heartbeat','lost':'post heartbeat'}[scenario_name],result
                assert result['restored']==(scenario_name not in ('wrong','reject'))
                if scenario_name=='lost': assert not result['post']['ack'] and result['post']['waits']==200
                meta.setdefault('faults',{})[scenario_name]=result['diagnostic']
                return data
            assert result['diagnostic']=='ok' and result['wait_calls']==3
            meta['simulation']=result
            (out/'MODEL-ONLY.bin').write_bytes(data)
            for index in (4,35,70,76,80,82,85,91,96,121):
                w=list(struct.unpack('<128I',data));w[index]^=1;w[-1]=-sum(w[:-1])&0xffffffff
                try: decode(meta,struct.pack('<128I',*w))
                except ValueError: continue
                raise AssertionError(index)
        return data
    pair.run=run
    try:
        for scenario_name in ('wrong','delay','frozen','unplug','timeout','reject','lost','normal'):
            results=pair.regress(out,body,symbols,test,True)
        return results
    finally: pair.run,base.OEM=original,oem


if __name__=='__main__':
    if len(sys.argv)==4 and sys.argv[1]=='decode':
        print(json.dumps(decode(json.loads(Path(sys.argv[2]).read_bytes()),Path(sys.argv[3]).read_bytes()),indent=2))
    elif len(sys.argv)==1 and __debug__:
        import pair
        root=pair.ROOT/'out/usb-hosted'/secrets.token_hex(4)
        root.mkdir(parents=True)
        window.build(pair,root,'hosted',guest=HERE.parent/'usb_gate/gate.c',extra=('-DHOSTED_DIAG',),
                     host_extra=('-DHOSTED_DIAG','-DUSB_GATE_REPORT'),verify=verify)
    else: raise SystemExit('hosted.py [decode MANIFEST.json LCDFAT.BIN]')
