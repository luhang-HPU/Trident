#!/usr/bin/env python3
"""Reuse the active 8-worker run; queue one strictly single-worker inference."""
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
parser=argparse.ArgumentParser()
parser.add_argument('--source-output',default=str(ROOT/'test-results/resnet18-neujeans-20261123'))
parser.add_argument('--output',default=str(ROOT/'test-results/resnet18-neujeans-threads-20261123'))
parser.add_argument('--cpu',type=int,default=8)
args=parser.parse_args()
SOURCE=Path(args.source_output).resolve();OUT=Path(args.output).resolve()
OUT.mkdir(parents=True,exist_ok=True)
if (OUT/'state.json').exists():raise RuntimeError('use a fresh output directory')

def now():return dt.datetime.now().astimezone().isoformat()
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def write_json(path,value):
    tmp=path.with_suffix(path.suffix+'.tmp');tmp.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n');tmp.replace(path)

state=dict(status='waiting_for_existing_jobs',started=now(),runner_pid=os.getpid(),N=65536,dnum=4,
           Q_count=20,QP_bits=1006,image=0,warmup_images=0,inference_jobs_concurrent=1,
           source=str(SOURCE),timing='first-image encrypted operator wall time; setup/keygen/encryption/reference/final decryption excluded',
           jobs=[dict(name='NeuJeans-8threads',threads=8,status='waiting'),dict(name='NeuJeans-1thread',threads=1,status='queued')])
def publish():
    state['updated']=now();write_json(OUT/'state.json',state)
    lines=['# ResNet18 NeuJeans：单线程与8线程纯推理时间','',f"状态：{state['status']}；更新：{state['updated']}。",'',
           '同一冻结程序和核心库、N65536、dnum4、Q20/P5、QP名义1006 bit、AvgPool、冻结distribution D31、图片0。每组首次推理一次，无整网预热。','',
           '8线程复用已启动的新版整网测试（CPU4–11）。等待该轮新版和控制版任务退出后，才在CPU8运行单线程新版；不会并发争抢资源。单线程应用、准备、DFT和多项式工作线程均为1；OpenMP/BLAS线程均为1。','',
           '**只统计密文算子墙钟时间**，排除密钥/离线矩阵准备、输入加密、明文参考和最终解密。推理期间按需编码的成本计入。两组都是完整密文网络，不使用明文前缀。','',
           '| 配置 | 状态 | 纯推理秒 | 分钟 | 密文预测 | FP64最大logits误差 |',
           '|:---|:---|---:|---:|---:|---:|']
    for j in state['jobs']:
        sec=j.get('inference_seconds')
        lines.append(f"| {j['threads']}线程 | {j['status']} | {f'{sec:.3f}' if sec is not None else '—'} | {f'{sec/60:.3f}' if sec is not None else '—'} | {j.get('prediction','—')} | {j.get('max_logit_error','—')} |")
    if all(j.get('passed') for j in state['jobs']):
        eight,one=state['jobs'];factor=one['inference_seconds']/eight['inference_seconds']
        lines+=['',f'8线程相对单线程加速 {factor:.3f}×，耗时减少 {(1-1/factor)*100:.2f}%。']
    lines+=['','两组均检查1000个有限logits、与冻结FP64 D31的最大误差≤0.01及预测一致，并核对17个融合位置/92次密文融合调用/8次普通刷新。8个工作线程可另有一个等待中的主线程。共享服务器上的单次观测，不是多次均值。', '',
            '8线程来源、命令、日志和资源记录见source-8threads.json及原结果目录；单线程记录见single-thread/。']
    if state.get('error'):lines+=['','```',state['error'],'```']
    (OUT/'RESULTS.zh-CN.md').write_text('\n'.join(lines)+'\n')

try:
    manifest=json.loads((SOURCE/'manifest.json').read_text())
    write_json(OUT/'source-manifest.json',manifest)
    publish()
    while True:
        original=json.loads((SOURCE/'state.json').read_text())
        job=next((j for j in original['jobs'] if j['name']=='network-neujeans'),None)
        if job:
            state['jobs'][0].update({k:v for k,v in job.items() if k not in ('name','environment')})
            state['jobs'][0]['threads']=8
            write_json(OUT/'source-8threads.json',job)
        state['source_status']=original['status'];publish()
        if original['status'] in ('finished','failed'):
            break
        old_pid=original['runner_pid']
        if not Path(f'/proc/{old_pid}').exists():raise RuntimeError('source runner exited without a final state; single-thread run was not started')
        time.sleep(10)
    if not state['jobs'][0].get('passed'):raise RuntimeError('8-thread network validation did not pass; do not benchmark an unvalidated version')
    if original.get('changed_files') or original.get('changed_preserved_files'):raise RuntimeError('source run reported changed frozen/preserved files')
    for p,h in {**manifest['sha256'],**manifest['input_sha256']}.items():
        if sha(Path(p))!=h:raise RuntimeError(f'frozen input changed: {p}')
    state['status']='running_single_thread';job=state['jobs'][1]
    folder=OUT/'single-thread';folder.mkdir()
    env={k:v for k,v in os.environ.items() if not k.startswith(('RESNET','POSEIDON_','OMP_','GOMP_','KMP_'))}
    env.update(RESNET18_THREADS='1',RESNET18_PREP_THREADS='1',RESNET18_NEUJEANS='1',OMP_NUM_THREADS='1',OMP_THREAD_LIMIT='1',
               OPENBLAS_NUM_THREADS='1',MKL_NUM_THREADS='1',BLIS_NUM_THREADS='1',NUMEXPR_NUM_THREADS='1',LD_LIBRARY_PATH=str(SOURCE/'frozen'))
    profile=APP.parent/'resnet18/functional_profiles/distribution_d31/profile.txt'
    command=['taskset','-c',str(args.cpu),'/usr/bin/time','-v','-o',str(folder/'resources.txt'),str(SOURCE/'frozen/resnet18_neujeans'),
             '0','0','4','--inference-only','--functional-profile',str(profile)]
    job.update(status='running',started=now(),command=command,cpu=args.cpu,
               environment={k:v for k,v in env.items() if k.startswith(('RESNET','OMP_','LD_LIBRARY'))},
               max_application_threads=0,affinity_valid=True)
    previous=set((APP/'result').glob('*.txt'));start=time.monotonic()
    with (folder/'console.log').open('w') as console,(folder/'thread-samples.jsonl').open('w') as samples:
        process=subprocess.Popen(command,cwd=ROOT,env=env,stdin=subprocess.DEVNULL,stdout=console,stderr=subprocess.STDOUT)
        job['wrapper_pid']=process.pid
        while process.poll() is None:
            pids=[process.pid];sample=dict(at=now(),processes=[])
            for pid in pids:
                try:
                    children=Path(f'/proc/{pid}/task/{pid}/children').read_text().split()
                    pids.extend(int(c) for c in children if int(c) not in pids)
                    tids=list(Path(f'/proc/{pid}/task').iterdir())
                    affinity=[sorted(os.sched_getaffinity(int(t.name))) for t in tids]
                    sample['processes'].append(dict(pid=pid,threads=len(tids),affinities=affinity))
                    # The launcher can be observed just before taskset binds it.
                    if pid!=process.pid:
                        job['max_application_threads']=max(job['max_application_threads'],len(tids))
                        job['affinity_valid'] &= all(set(a)=={args.cpu} for a in affinity)
                except OSError:pass
            samples.write(json.dumps(sample)+'\n');samples.flush()
            job['process_seconds_so_far']=time.monotonic()-start
            traces=sorted(set((APP/'result').glob('*.txt'))-previous)
            if traces:
                job['live_trace']=str(traces[-1]);lines=traces[-1].read_text(errors='replace').splitlines()
                job['last_trace_line']=lines[-1] if lines else ''
            publish();time.sleep(10)
        job.update(returncode=process.returncode,ended=now(),process_seconds=time.monotonic()-start)
    traces=sorted(set((APP/'result').glob('*.txt'))-previous);(folder/'traces').mkdir()
    for p in traces:shutil.copy2(p,folder/'traces'/p.name)
    job['traces']=[str(folder/'traces'/p.name) for p in traces]
    body='\n'.join(p.read_text(errors='replace') for p in traces)
    timing=re.search(r'encrypted inference time : (\d+) ms',body)
    result=re.search(r'^final_logits_real:(.*)$',body,re.M)
    values=list(map(float,result[1].split())) if result else []
    reference=json.loads((ROOT/'test-results/resnet18-compare10-20261109-1705/logits/N65536-image0.json').read_text())['standalone_plain']
    if timing:job['inference_seconds']=int(timing[1])/1000
    job['finite_1000_logits']=len(values)==1000 and all(math.isfinite(v) for v in values)
    if job['finite_1000_logits']:
        job['prediction']=max(range(1000),key=values.__getitem__)
        job['max_logit_error']=max(abs(a-b) for a,b in zip(values,reference))
        write_json(folder/'logits.json',dict(plain=reference,cipher=values))
    job['counts_valid']='functional_summary: sites=17 pack_calls=92 ordinary_refresh_calls=8' in body
    job['passed']=job['returncode']==0 and bool(timing) and job['finite_1000_logits'] and job.get('max_logit_error',math.inf)<=.01 and job.get('prediction')==65 and job['counts_valid'] and job['affinity_valid'] and job['max_application_threads']==1
    job['status']='passed' if job['passed'] else 'failed'
    state['changed_files']=[p for p,h in {**manifest['sha256'],**manifest['input_sha256']}.items() if sha(Path(p))!=h]
    state['passed']=job['passed'] and not state['changed_files']
    state['status']='finished' if state['passed'] else 'failed'
except Exception:state.update(status='failed',passed=False,error=traceback.format_exc())
finally:
    state['ended']=now();publish();(OUT/'RUN_FINISHED').write_text(state['status']+'\n')
