#!/usr/bin/env python3
"""Production component check followed by two serial whole-network jobs."""
import argparse
import datetime as dt
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
import traceback

ROOT=Path(__file__).resolve().parents[2]
APP=Path(__file__).resolve().parent
BUILD=APP.parent/'build-resnet18-neujeans'
parser=argparse.ArgumentParser()
parser.add_argument('--output',default=str(ROOT/'test-results/resnet18-neujeans-20261123'))
parser.add_argument('--threads',type=int,default=8)
parser.add_argument('--cpu',default='4-11')
args=parser.parse_args()
OUT=Path(args.output).resolve();OUT.mkdir(parents=True,exist_ok=True)
PROFILE=APP.parent/'resnet18/functional_profiles/distribution_d31/profile.txt'
REFERENCE=ROOT/'test-results/resnet18-compare10-20261109-1705/logits/N65536-image0.json'
plain=json.loads(REFERENCE.read_text())['standalone_plain']
assert len(plain)==1000 and all(math.isfinite(v) for v in plain)

def now():return dt.datetime.now().astimezone().isoformat()
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def write_json(p,value):
    tmp=p.with_suffix(p.suffix+'.tmp');tmp.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n');tmp.replace(p)

state=dict(status='preparing',started=now(),runner_pid=os.getpid(),N=65536,dnum=4,Q_count=20,QP_bits=1006,
           image=0,threads=args.threads,cpu=args.cpu,warmup_images=0,inference_jobs_concurrent=1,
           timing='first-image encrypted operation wall time; key preparation, input encryption, plaintext diagnostics and final decryption excluded',jobs=[])
def publish():
    state['updated']=now();write_json(OUT/'state.json',state)
    lines=['# ResNet18 NeuJeans 新版验证与对照','',f"状态：{state['status']}；更新：{state['updated']}。",'',
           'N65536、dnum4、Q20/P5、QP名义1006 bit、冻结distribution D31、AvgPool、图片0。新路径仅替换最后块两次3×3卷积和分类头。','',
           f'全网任务串行、{args.threads}线程、CPU {args.cpu}；无整网预热，每组首次推理一次。两个模式使用同一冻结程序和核心库。纯推理时间不包含密钥准备、输入加密、明文参考和最终解密。','',
           '| 任务 | 状态 | 纯推理秒 | 密文预测 | FP64最大logits误差 |',
           '|:---|:---|---:|---:|---:|']
    for j in state['jobs']:
        lines.append(f"| {j['name']} | {j['status']} | {j.get('inference_seconds','—')} | {j.get('prediction','—')} | {j.get('max_logit_error','—')} |")
    jobs={j['name']:j for j in state['jobs']}
    if all(jobs.get(k,{}).get('passed') for k in ('network-neujeans','network-control')):
        a=jobs['network-control']['inference_seconds'];b=jobs['network-neujeans']['inference_seconds']
        lines+=['',f'新版耗时减少 {(1-b/a)*100:.3f}%，加速 {a/b:.4f}×，每张节省 {a-b:.3f}s。单次观测，不是多图均值。']
    lines+=['','`actual-block-image0` 含明文前缀，只是实际N、模型权重和真实最后块输入的组件验证，不能作为整网推理。`network-*` 是从输入加密开始的完整密文网络，逐项核对全部1000个logits，门槛0.01及预测一致。', '',
            '原版118个文件的保留清单在preserved-files.json；没有覆盖原程序或修改Poseidon根CMake。新版本使用支持共享hoisting的核心，内部control用于区分核心版本和算法变化；此前旧二进制的历史时间不能直接当作同条件消融。']
    if state.get('error'):lines+=['','```',state['error'],'```']
    (OUT/'RESULTS.zh-CN.md').write_text('\n'.join(lines)+'\n')

def execute(name,binary,arguments,extra_env=None,network=False,pass_marker='PASS actual_N65536_C512_D31_1000_logits'):
    folder=OUT/name;folder.mkdir(exist_ok=False)
    job=dict(name=name,status='running',started=now());state['jobs'].append(job)
    env={k:v for k,v in os.environ.items() if not k.startswith(('RESNET','POSEIDON_','OMP_','GOMP_','KMP_'))}
    env.update(OMP_NUM_THREADS='1',OMP_THREAD_LIMIT='1',OPENBLAS_NUM_THREADS='1',MKL_NUM_THREADS='1',BLIS_NUM_THREADS='1',
               RESNET18_THREADS=str(args.threads),RESNET18_PREP_THREADS=str(args.threads),LD_LIBRARY_PATH=str(OUT/'frozen'))
    if extra_env:env.update(extra_env)
    command=['taskset','-c',args.cpu,'/usr/bin/time','-v','-o',str(folder/'resources.txt'),str(OUT/'frozen'/binary)]+arguments
    job['command']=command;job['environment']={k:v for k,v in env.items() if k.startswith(('RESNET','OMP_','LD_LIBRARY'))}
    initial=set((APP/'result').glob('*.txt'))
    start=time.monotonic()
    with (folder/'console.log').open('w') as log,(folder/'thread-samples.jsonl').open('w') as samples:
        process=subprocess.Popen(command,cwd=ROOT,env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
        job['wrapper_pid']=process.pid;job['affinity_valid']=True;job['max_application_threads']=0
        allowed=set()
        for part in args.cpu.split(','):
            limits=list(map(int,part.split('-')));allowed.update(range(limits[0],limits[-1]+1))
        while process.poll() is None:
            pids=[process.pid];sample=dict(at=now(),processes=[])
            for pid in pids:
                try:
                    children=Path(f'/proc/{pid}/task/{pid}/children').read_text().split()
                    pids.extend(int(c) for c in children if int(c) not in pids)
                except OSError:pass
                try:
                    tids=list(Path(f'/proc/{pid}/task').iterdir())
                    affinity=[sorted(os.sched_getaffinity(int(t.name))) for t in tids]
                    sample['processes'].append(dict(pid=pid,threads=len(tids),affinities=affinity))
                    if pid!=process.pid:
                        job['affinity_valid'] &= all(set(a)<=allowed for a in affinity)
                        job['max_application_threads']=max(job['max_application_threads'],len(tids))
                except OSError:pass
            samples.write(json.dumps(sample)+'\n');samples.flush()
            job['process_seconds_so_far']=time.monotonic()-start
            traces=sorted(set((APP/'result').glob('*.txt'))-initial)
            if traces:
                job['live_trace']=str(traces[-1]);body=traces[-1].read_text(errors='replace').splitlines()
                job['last_trace_line']=body[-1] if body else ''
            publish();time.sleep(10)
        job.update(returncode=process.returncode,ended=now(),process_seconds=time.monotonic()-start)
    job['passed']=job['returncode']==0 and job['affinity_valid']
    if network:
        traces=sorted(set((APP/'result').glob('*.txt'))-initial);(folder/'traces').mkdir()
        for p in traces:shutil.copy2(p,folder/'traces'/p.name)
        job['traces']=[str(folder/'traces'/p.name) for p in traces]
        body='\n'.join(p.read_text(errors='replace') for p in traces)
        match=re.search(r'encrypted inference time : (\d+) ms',body)
        logits=re.search(r'^final_logits_real:(.*)$',body,re.M)
        if match:job['inference_seconds']=int(match[1])/1000
        if logits:
            values=list(map(float,logits[1].split()))
            job['finite_1000_logits']=len(values)==1000 and all(math.isfinite(v) for v in values)
            if job['finite_1000_logits']:
                job['max_logit_error']=max(abs(a-b) for a,b in zip(values,plain))
                job['prediction']=max(range(1000),key=values.__getitem__)
                write_json(folder/'logits.json',dict(plain=plain,cipher=values))
        refresh=8 if name=='network-neujeans' else 9
        job['counts_valid']=f'functional_summary: sites=17 pack_calls=92 ordinary_refresh_calls={refresh}' in body
        job['passed'] &= bool(match) and job.get('finite_1000_logits',False) and job.get('max_logit_error',math.inf)<=.01 and job.get('prediction')==65 and job['counts_valid']
    else:
        text=(folder/'console.log').read_text()
        job['passed'] &= pass_marker in text
        match=re.search(r'plain_prediction=(\d+) encrypted_prediction=(\d+) max_logit_error=([\d.eE+-]+)',text)
        if match:job.update(plain_prediction=int(match[1]),prediction=int(match[2]),max_logit_error=float(match[3]))
    job['status']='passed' if job['passed'] else 'failed';publish()
    if not job['passed']:raise RuntimeError(f'{name} validation failed; inspect {folder}')

try:
    if not (OUT/'preserved-files.json').exists():
        preserved_paths=[]
        for directory in ('resnet18','resnet18_859','resnet18_65536_compact','resnet20_neujeans_opt'):
            preserved_paths += [p for p in (APP.parent/directory).iterdir() if p.is_file()]
        for relative in ('build-cpu-hoist/bin/resnet18','Trident/build-resnet18-65536-compact/resnet18_65536_compact',
                         'Trident/build-resnet18-859/resnet18_859','build-cpu-859-core/libposeidon_shared.so','build-resnet20-v2-core/libposeidon_shared.so'):
            p=ROOT/relative
            if p.exists():preserved_paths.append(p)
        write_json(OUT/'preserved-files.json',{str(p.relative_to(ROOT)):sha(p) for p in preserved_paths})
    (OUT/'frozen').mkdir(exist_ok=False)
    manifest=dict(created=now(),sha256={},input_sha256={})
    for name in ('resnet18_neujeans','resnet18_neujeans_block_probe','resnet18_neujeans_test'):
        dest=OUT/'frozen'/name;shutil.copy2(BUILD/name,dest);manifest['sha256'][str(dest)]=sha(dest)
    dest=OUT/'frozen/libposeidon_shared.so';shutil.copy2(ROOT/'build-resnet20-v2-core/libposeidon_shared.so',dest)
    manifest['sha256'][str(dest)]=sha(dest)
    sources=list(APP.glob('*.cpp'))+list(APP.glob('*.h'))+list(APP.glob('CMakeLists.txt'))+list((APP.parent/'resnet18_859').glob('*.cpp'))+list((APP.parent/'resnet18_859').glob('*.h'))
    sources += [APP.parent/'resnet20_dnum4_precision'/n for n in ('parallel_dft.cpp','parallel_dft.h','parallel_utils.h')]
    inputs=[REFERENCE,PROFILE]
    for d in ('pretrained_parameters','testFile','functional_profiles/distribution_d31'):
        inputs+=list(p for p in (APP.parent/'resnet18'/d).rglob('*') if p.is_file())
    inputs+=list((APP.parent/'resnet20/functional_params').glob('*.txt'))
    for path in set(inputs+sources):manifest['input_sha256'][str(path)]=sha(path)
    write_json(OUT/'manifest.json',manifest);state['status']='running';publish()
    execute('components-N65536','resnet18_neujeans_test',['16'],pass_marker='PASS logN=16')
    execute('actual-block-image0','resnet18_neujeans_block_probe',['0'])
    for mode in ('neujeans','control'):
        execute('network-'+mode,'resnet18_neujeans',['0','0','4','--inference-only','--functional-profile',str(PROFILE)],
                dict(RESNET18_NEUJEANS='1' if mode=='neujeans' else '0'),network=True)
    state['changed_files']=[p for p,h in {**manifest['sha256'],**manifest['input_sha256']}.items() if sha(Path(p))!=h]
    preserved=json.loads((OUT/'preserved-files.json').read_text())
    state['changed_preserved_files']=[p for p,h in preserved.items() if sha(ROOT/p)!=h]
    if state['changed_files'] or state['changed_preserved_files']:raise RuntimeError('frozen or preserved files changed')
    state.update(status='finished',passed=True)
except Exception:state.update(status='failed',passed=False,error=traceback.format_exc())
finally:
    state['ended']=now();publish();(OUT/'RUN_FINISHED').write_text(state['status']+'\n')
