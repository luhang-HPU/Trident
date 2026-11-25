#!/usr/bin/env python3
"""Sequential, pinned, single-thread A/B runs against the untouched executable.

The first image is evaluated once as an excluded warmup in each process. Only
formal encrypted-forward timers are compared; thread/process evidence and all
raw traces are retained. Run from any directory; no baseline files are edited.
"""
import argparse
import csv
import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import re
import statistics
import subprocess
import time
import traceback

ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path(__file__).resolve().parent
REFERENCE = ROOT / 'test-results/resnet20-dnum4-opt-20261112/plain-d31.json'
JOBS = [
    ('optimized5', '优化版：5处NeuJeans', 'Trident/build-resnet20-neujeans-opt/resnet20_neujeans',
     'Trident/resnet20_neujeans_opt/result', ['--legacy-downsample']),
    ('optimized6', '优化版：6处NeuJeans', 'Trident/build-resnet20-neujeans-opt/resnet20_neujeans',
     'Trident/resnet20_neujeans_opt/result', ['--polyphase-downsample']),
    ('original', '原881-bit/C23版', 'Trident/build-resnet20-dnum4-precision/resnet20',
     'Trident/resnet20_dnum4_precision/result', ['--fast', '--inference-only', '--carrier-degree', '23']),
]

def now():
    return datetime.datetime.now().astimezone().isoformat()

def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1048576), b''):
            h.update(block)
    return h.hexdigest()

def dump(path, obj):
    temporary = path.with_suffix(path.suffix + '.tmp')
    temporary.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + '\n')
    temporary.replace(path)

def process_tree(pid):
    todo, result = [pid], []
    for pid in todo:
        base = Path('/proc') / str(pid)
        try:
            todo.extend(int(x) for x in (base/'task'/str(pid)/'children').read_text().split() if int(x) not in todo)
            threads = []
            for task in (base/'task').iterdir():
                try:
                    threads.append({'tid': int(task.name), 'affinity': sorted(os.sched_getaffinity(int(task.name)))})
                except (FileNotFoundError, ProcessLookupError):
                    pass
            result.append({'pid': pid, 'comm': (base/'comm').read_text().strip(), 'threads': threads})
        except (FileNotFoundError, ProcessLookupError):
            pass
    return result

def validate_values(values, image, reference):
    assert len(values) == 10 and all(math.isfinite(x) for x in values)
    expected = reference['logits'][image]
    error = max(abs(a-b) for a, b in zip(values, expected))
    prediction = max(range(10), key=values.__getitem__)
    plain = max(range(10), key=expected.__getitem__)
    assert error <= .01 and prediction == plain, (image, error, prediction, plain)
    return dict(max_logit_error=error, prediction=prediction, plain_prediction=plain)

def parse_trace(path, name, reference):
    if name != 'original':
        record = json.loads(path.read_text())
        image = record['image']
        assert record['passed'] and record['mode'] == 'hybrid' and record['timing_mode'] == 'encrypted_only'
        assert record['shared_residual'] and record['polyphase_downsample'] == (name == 'optimized6')
        count = 6 if name == 'optimized6' else 5
        assert record['neujeans_calls'] == count and record['legacy_calls'] == 19-count
        assert record['output_level'] == 2 and not record['mock'] and not record['plaintext_prefix']
        assert max(abs(a-b) for a,b in zip(record['plain_logits'],reference['logits'][image])) < 1e-10
    else:
        body = path.read_text()
        image = int(re.search(r'_image(\d+)_', path.name)[1])
        assert 'route=functional_relu logN=15 log_slots=14' in body
        assert 'timing_mode=encrypted_only' in body and 'bootstrap_threads=1' in body
        assert 'carrier_degree=23 carrier_doublings=3' in body and 'optimized: 1 workers=1' in body
        q = list(map(int,re.search(r'^Q_primes:(.+)$',body,re.M)[1].split()))
        p = list(map(int,re.search(r'^P_primes:(.+)$',body,re.M)[1].split()))
        assert [x.bit_length() for x in q] == [38,25,24,24]+[38]*15
        assert [x.bit_length() for x in p] == [40]*5
        assert re.findall(r'^functional_relu site=(\d+).*?input_level=(\d+) output_level=(\d+)',body,re.M) == [(str(i),'2','3') for i in range(19)]
        values = list(map(float,re.search(r'^final_logits:\s*(.+)$',body,re.M)[1].split()))
        record = dict(image=image, warmup='_warmup' in path.name, logits=values,
                      inference_seconds=int(re.search(r'^encrypted inference time : (\d+) ms',body,re.M)[1])/1000)
    record.update(validate_values(record['logits'], image, reference))
    record['trace'] = str(path)
    return record

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--cpu', type=int, default=8)
    parser.add_argument('--images', type=int, default=2, choices=range(1,11))
    parser.add_argument('--variants', nargs='+', choices=[j[0] for j in JOBS], default=['optimized6','original'])
    parser.add_argument('--wait-for-log', type=Path)
    args = parser.parse_args()
    if len(args.variants)!=len(set(args.variants)) or 'original' not in args.variants:
        parser.error('choose distinct variants including original')
    jobs=[next(j for j in JOBS if j[0]==name) for name in args.variants]
    assert args.cpu in os.sched_getaffinity(0)
    out = args.output.resolve(); out.mkdir(parents=True, exist_ok=True)
    reference = json.loads(REFERENCE.read_text())
    state = dict(started=now(), status='waiting', cpu=args.cpu, threads=1, bootstrap_threads=1,
                 N=32768, dnum=4, Q_bits=[38,25,24,24]+[38]*15, P_bits=[40]*5,
                 warmup_per_process=1, formal_images=list(range(args.images)), jobs=[])

    def publish():
        state['updated'] = now(); dump(out/'state.json', state)
        lines = ['# ResNet20 NeuJeans优化：单线程整网实测', '', f"状态：{state['status']}；更新：{state['updated']}。", '',
                 'N=32768，dnum=4，Q19/P5，QP预算881 bit，C23/D31，应用与自举均1线程。',
                 f'所有线程固定逻辑CPU{args.cpu}；各版本依次运行，先预热图片0一次，再正式运行前{args.images}张图片。',
                 '纯推理包含全部密文卷积、布局转换、残差、融合自举和分类头；不含准备/建钥/加密/预热/明文参考/最终解密。', '',
                 '| 版本 | 状态 | 平均秒/张 | 相对原版用时变化 |', '|:---|:---|---:|---:|']
        baseline = next((j for j in state['jobs'] if j['name']=='original' and j.get('passed')), None)
        rows = []
        for job in state['jobs']:
            mean = job.get('mean_inference_seconds'); change = '—'
            if mean is not None and baseline:
                change = f"{100*(mean/baseline['mean_inference_seconds']-1):+.3f}%"
            lines.append(f"| {job['display_name']} | {job['status']} | {f'{mean:.6f}' if mean is not None else '—'} | {change} |")
            for record in job.get('records', []):
                rows.append(dict(version=job['name'], image=record['image'], warmup=record['warmup'],
                                 inference_seconds=record['inference_seconds'], prediction=record['prediction'],
                                 plain_prediction=record['plain_prediction'], max_logit_error=record['max_logit_error']))
        lines += ['', '| 版本 | 图片 | 纯推理秒数 | 密文/明文预测 | 最大logits误差 |', '|:---|---:|---:|:---|---:|']
        for row in rows:
            if not row['warmup']:
                lines.append(f"| {row['version']} | {row['image']} | {row['inference_seconds']:.6f} | {row['prediction']} / {row['plain_prediction']} | {row['max_logit_error']:.9f} |")
        if state.get('winner'):
            lines += ['', f"验证通过的最快优化配置：{state['winner']}；平均用时减少{state['time_reduction_percent']:.3f}%。"]
        lines += ['', '共享服务器外部负载未隔离；这是所列图片的实测结果，不代表数据集准确率或任意输入误差保证。',
                  'manifest.json保存源码/二进制/模型数据哈希；各版本保留命令、控制台、线程采样、资源记录和原始轨迹。']
        (out/'RESULTS.zh-CN.md').write_text('\n'.join(lines)+'\n')
        if rows:
            with (out/'timings.csv').open('w',encoding='utf-8-sig',newline='') as f:
                writer=csv.DictWriter(f,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)

    publish()
    if args.wait_for_log:
        while True:
            body = args.wait_for_log.read_text(errors='replace') if args.wait_for_log.exists() else ''
            if 'PASS whole_network=1' in body:
                time.sleep(2); break
            if 'FAIL:' in body:
                raise RuntimeError('preliminary correctness failed: '+str(args.wait_for_log))
            time.sleep(10)
    paths = set(json.loads((ROOT/'test-results/resnet20-single-thread-ab-20261122-163755/manifest.json').read_text())['sha256'])
    paths.update(str(p.relative_to(ROOT)) for p in SOURCE.iterdir() if p.suffix in ('.cpp','.h','.py') or p.name=='CMakeLists.txt')
    paths.update(job[2] for job in jobs)
    manifest = dict(started=now(), sha256={p:sha(ROOT/p) for p in sorted(paths)},
                    host=subprocess.check_output(['lscpu'],text=True), load_before=Path('/proc/loadavg').read_text().strip())
    dump(out/'manifest.json',manifest)
    state['status']='running';publish()
    for name, display, binary, result_dir, extra in jobs:
        directory=out/name;directory.mkdir(exist_ok=True)
        result_dir=ROOT/result_dir;result_dir.mkdir(exist_ok=True);before=set(result_dir.glob('*'))
        env={k:v for k,v in os.environ.items() if not k.startswith(('RESNET','POSEIDON_','OMP_','MKL_','OPENBLAS_','BLIS_','NUMEXPR_'))}
        env.update(OMP_NUM_THREADS='1',OMP_THREAD_LIMIT='1',OPENBLAS_NUM_THREADS='1',MKL_NUM_THREADS='1',
                   BLIS_NUM_THREADS='1',NUMEXPR_NUM_THREADS='1',RESNET20_THREADS='1',RESNET20_BOOTSTRAP_THREADS='1',
                   RESNET20_CTS_BSGS_LOG_RATIO='2',RESNET20_PLAINTEXT_CACHE_MB='16384',LD_LIBRARY_PATH=str(ROOT/'build-resnet20-v2-core'))
        command=['/usr/bin/taskset','-c',str(args.cpu),'/usr/bin/time','-v','-o',str(directory/'resources.txt'),
                 str(ROOT/binary),'0',str(args.images-1),'--warmup','1']+extra
        dump(directory/'command.json',dict(command=command,environment={k:v for k,v in env.items() if k.startswith(('RESNET','OMP','MKL','OPENBLAS','BLIS','NUMEXPR','LD_LIBRARY'))}))
        job=dict(name=name,display_name=display,status='running',started=now(),max_observed_threads=0,affinity_valid=True)
        state['jobs'].append(job);publish();start=time.monotonic()
        with (directory/'console.log').open('w') as log,(directory/'thread-samples.jsonl').open('w') as samples:
            proc=subprocess.Popen(command,cwd=ROOT,env=env,stdout=log,stderr=subprocess.STDOUT,
                                  preexec_fn=lambda:os.sched_setaffinity(0,{args.cpu}))
            job['pid']=proc.pid
            while proc.poll() is None:
                tree=process_tree(proc.pid);samples.write(json.dumps(dict(time=now(),processes=tree))+'\n');samples.flush()
                for process in tree:
                    job['max_observed_threads']=max(job['max_observed_threads'],len(process['threads']))
                    job['affinity_valid'] &= all(t['affinity']==[args.cpu] for t in process['threads'])
                job['process_seconds_so_far']=time.monotonic()-start;publish();time.sleep(10)
        job.update(returncode=proc.returncode,ended=now(),process_seconds=time.monotonic()-start)
        copies=directory/'traces';copies.mkdir(exist_ok=True)
        for path in sorted(set(result_dir.glob('*'))-before):
            if path.is_file():(copies/path.name).write_bytes(path.read_bytes())
        try:
            assert proc.returncode==0, 'executable failed; see console.log'
            paths=sorted(copies.glob('*image*.txt' if name=='original' else 'hybrid_*.json'))
            records=[parse_trace(p,name,reference) for p in paths]
            formal=sorted((r for r in records if not r['warmup']),key=lambda r:r['image'])
            assert len(records)==args.images+1 and len(formal)==args.images
            assert [r['image'] for r in formal]==list(range(args.images))
            assert job['max_observed_threads']==1 and job['affinity_valid']
            job.update(records=records,mean_inference_seconds=statistics.mean(r['inference_seconds'] for r in formal),
                       passed=True,status='passed')
        except Exception:
            job.update(passed=False,status='failed',error=traceback.format_exc())
        publish()
    state['changed_files']=[p for p,h in manifest['sha256'].items() if not (ROOT/p).is_file() or sha(ROOT/p)!=h]
    state['passed']=all(j.get('passed') for j in state['jobs']) and not state['changed_files']
    baseline=next((j for j in state['jobs'] if j['name']=='original' and j.get('passed')),None)
    options=[j for j in state['jobs'] if j['name']!='original' and j.get('passed')]
    if baseline and options:
        best=min(options,key=lambda j:j['mean_inference_seconds'])
        state.update(winner=best['name'],time_reduction_percent=100*(1-best['mean_inference_seconds']/baseline['mean_inference_seconds']))
        state['faster_than_original']=state['time_reduction_percent']>0
    state.update(status='finished',ended=now());publish()
    (out/'RUN_FINISHED').write_text(now()+'\n')
    (SOURCE/'SINGLE_THREAD_RESULTS.zh-CN.md').write_text((out/'RESULTS.zh-CN.md').read_text()+f'\n原始记录：`{out.relative_to(ROOT)}`。\n')
    dump(SOURCE/'single-thread-results.json',state)

if __name__=='__main__':
    main()
