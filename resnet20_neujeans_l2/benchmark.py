#!/usr/bin/env python3
"""Pinned sequential whole-network L2/L3 comparison; never edits the L3 version."""
import argparse,csv,datetime,hashlib,importlib.util,json,math,os,re,statistics,subprocess,sys,time,traceback
from pathlib import Path
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[2]
SOURCE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('l3_measurement_helpers',ROOT/'Trident/resnet20_neujeans_opt/benchmark.py')
helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)
REFERENCE=ROOT/'test-results/resnet20-dnum4-opt-20261112/plain-d31.json'
JOBS=[('two_level','两层实验版/Q18','Trident/build-resnet20-neujeans-l2/resnet20_neujeans_l2','Trident/resnet20_neujeans_l2/result'),
      ('current_three_level','当前三层版/Q19','Trident/build-resnet20-neujeans-opt/resnet20_neujeans','Trident/resnet20_neujeans_opt/result')]
def now():return datetime.datetime.now().astimezone().isoformat()
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1048576),b''):h.update(b)
 return h.hexdigest()
def dump(p,data):
 t=p.with_suffix(p.suffix+'.tmp');t.write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n');t.replace(p)
def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True)
 parser.add_argument('--cpu',type=int,default=8);parser.add_argument('--images',type=int,default=2,choices=range(1,11));args=parser.parse_args()
 assert args.cpu in os.sched_getaffinity(0)
 out=args.output.resolve();out.mkdir(parents=True,exist_ok=True)
 assert not (out/'state.json').exists(),'use a fresh measurement directory'
 reference=json.loads(REFERENCE.read_text());state=dict(started=now(),status='preparing',N=32768,dnum=4,QP_budget=881,
  cpu=args.cpu,threads=1,bootstrap_threads=1,formal_images=list(range(args.images)),warmup_per_version=1,jobs=[])
 def publish():
  state['updated']=now();dump(out/'state.json',state)
  rows=[];lines=['# ResNet20：卷积＋S2C两层实验','',f"状态：{state['status']}；更新：{state['updated']}。",'',
    f'两版N=32768、dnum=4、QP名义预算881 bit，C23/D31冻结系数相同；计算/自举均1线程，固定CPU{args.cpu}。',
    f'先两层版、后三层版，依次运行；每版预热图片0一次，正式测前{args.images}张图。',
    '纯推理包含全部密文计算；不含公开计划/常量准备、密钥、输入加密、预热、明文参考、最终解密。','',
    '| 版本 | Q素数/计算位宽 | 状态 | 平均秒/张 |','|:---|:---|:---|---:|']
  for j in state['jobs']:
   mean=j.get('mean_inference_seconds');config='18 / 37+36' if j['name']=='two_level' else '19 / 25+24+24'
   lines.append(f"| {j['display_name']} | {config} | {j['status']} | {f'{mean:.6f}' if mean is not None else '—'} |")
   for r in j.get('records',[]):rows.append(dict(version=j['name'],image=r['image'],warmup=r['warmup'],inference_seconds=r['inference_seconds'],prediction=r['prediction'],plain_prediction=r['plain_prediction'],max_logit_error=r['max_logit_error']))
  lines+=['','| 版本 | 图片 | 纯推理秒数 | 密文/明文预测 | 最大logits误差 |','|:---|---:|---:|:---|---:|']
  for r in rows:
   if not r['warmup']:lines.append(f"| {r['version']} | {r['image']} | {r['inference_seconds']:.6f} | {r['prediction']} / {r['plain_prediction']} | {r['max_logit_error']:.9f} |")
  if 'time_change_percent' in state:
   delta=state['time_change_percent'];lines+=['',f"两层版相对当前三层版平均耗时{'增加' if delta>=0 else '减少'}{abs(delta):.3f}%。"]
  if 'passed' in state:lines+=['',f"正确性、单线程与冻结文件核验通过：{state['passed']}。"]
  lines+=['','两层版：Q=[38,37,36]+15×38，最高L17，自举尾部15层，输出L2，分类头输出L1。',
    '三层版：Q=[38,25,24,24]+15×38，最高L18，自举尾部15层，输出L3，分类头输出L2。',
    '两版P均5×40；这是两套完整参数方案的比较，不是只改变一个矩阵的消融。',
    '共享服务器外部负载未隔离；所列样本不代表整个数据集准确率。原始命令、哈希、线程采样和轨迹保留在本目录。']
  (out/'RESULTS.zh-CN.md').write_text('\n'.join(lines)+'\n')
  if rows:
   with (out/'timings.csv').open('w',encoding='utf-8-sig',newline='') as f:
    w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
 publish()
 preserved=json.loads((SOURCE/'preserved-manifest.json').read_text())['sha256']
 assert all((ROOT/p).is_file() and sha(ROOT/p)==h for p,h in preserved.items()),'preserved version changed before measurement'
 paths=set(preserved);paths.update(str(p.relative_to(ROOT)) for p in SOURCE.iterdir() if p.suffix in ('.cpp','.h','.py') or p.name=='CMakeLists.txt')
 paths.update(j[2] for j in JOBS)
 manifest=dict(started=now(),sha256={p:sha(ROOT/p) for p in sorted(paths)},host=subprocess.check_output(['lscpu'],text=True),load_before=Path('/proc/loadavg').read_text().strip())
 dump(out/'manifest.json',manifest);state['status']='running';publish()
 for name,display,binary,result_path in JOBS:
  directory=out/name;directory.mkdir();result_dir=ROOT/result_path;result_dir.mkdir(exist_ok=True);before=set(result_dir.glob('*'))
  env={k:v for k,v in os.environ.items() if not k.startswith(('RESNET','POSEIDON_','OMP_','MKL_','OPENBLAS_','BLIS_','NUMEXPR_'))}
  env.update(OMP_NUM_THREADS='1',OMP_THREAD_LIMIT='1',OPENBLAS_NUM_THREADS='1',MKL_NUM_THREADS='1',BLIS_NUM_THREADS='1',NUMEXPR_NUM_THREADS='1',RESNET20_THREADS='1',RESNET20_BOOTSTRAP_THREADS='1',RESNET20_CTS_BSGS_LOG_RATIO='2',RESNET20_PLAINTEXT_CACHE_MB='16384',LD_LIBRARY_PATH=str(ROOT/'build-resnet20-v2-core'))
  command=['/usr/bin/taskset','-c',str(args.cpu),'/usr/bin/time','-v','-o',str(directory/'resources.txt'),str(ROOT/binary),'0',str(args.images-1),'--warmup','1']
  dump(directory/'command.json',dict(command=command,environment={k:v for k,v in env.items() if k.startswith(('RESNET','OMP','MKL','OPENBLAS','BLIS','NUMEXPR','LD_LIBRARY'))}))
  j=dict(name=name,display_name=display,status='running',started=now(),max_observed_threads=0,affinity_valid=True);state['jobs'].append(j);start=time.monotonic()
  with (directory/'console.log').open('w') as log,(directory/'thread-samples.jsonl').open('w') as samples:
   proc=subprocess.Popen(command,cwd=ROOT,env=env,stdout=log,stderr=subprocess.STDOUT,preexec_fn=lambda:os.sched_setaffinity(0,{args.cpu}));j['pid']=proc.pid;publish()
   while proc.poll() is None:
    tree=helper.process_tree(proc.pid);samples.write(json.dumps(dict(time=now(),processes=tree))+'\n');samples.flush()
    for p in tree:
     j['max_observed_threads']=max(j['max_observed_threads'],len(p['threads']));j['affinity_valid'] &= all(t['affinity']==[args.cpu] for t in p['threads'])
    j['process_seconds_so_far']=time.monotonic()-start;publish();time.sleep(10)
  j.update(returncode=proc.returncode,ended=now(),process_seconds=time.monotonic()-start)
  copies=directory/'traces';copies.mkdir()
  for p in sorted(set(result_dir.glob('*'))-before):
   if p.is_file():(copies/p.name).write_bytes(p.read_bytes())
  try:
   assert proc.returncode==0,'executable failed; see console.log'
   records=[]
   for p in sorted(copies.glob('*.json')):
    if name=='current_three_level':r=helper.parse_trace(p,'optimized6',reference)
    else:
     r=json.loads(p.read_text());assert r['passed'] and r['mode']=='two_level' and r['timing_mode']=='encrypted_only'
     assert r['N']==32768 and r['dnum']==4 and r['q_count']==18 and r['QP_budget']==881
     assert r['application_levels']==2 and r['alignment_drops']==0 and r['output_level']==1
     assert r['legacy_calls']==13 and r['neujeans_calls']==6 and not r['mock'] and not r['plaintext_prefix']
     assert max(abs(a-b) for a,b in zip(r['plain_logits'],reference['logits'][r['image']]))<1e-10
     r.update(helper.validate_values(r['logits'],r['image'],reference));r['trace']=str(p)
    records.append(r)
   formal=sorted((r for r in records if not r['warmup']),key=lambda r:r['image'])
   assert len(records)==args.images+1 and len(formal)==args.images and [r['image'] for r in formal]==list(range(args.images))
   assert j['max_observed_threads']==1 and j['affinity_valid']
   if name=='two_level':
    body=(directory/'console.log').read_text();sites=re.findall(r'activation site=(\d+) route=\w+ application_levels=2 coefficient_level=0 output_level=2',body)
    assert sites==[str(i) for _ in range(args.images+1) for i in range(19)]
   j.update(records=records,mean_inference_seconds=statistics.mean(r['inference_seconds'] for r in formal),passed=True,status='passed')
  except Exception:j.update(passed=False,status='failed',error=traceback.format_exc())
  publish()
 changed=[p for p,h in manifest['sha256'].items() if not (ROOT/p).is_file() or sha(ROOT/p)!=h]
 state.update(status='finished',ended=now(),changed_files=changed,passed=not changed and all(j.get('passed') for j in state['jobs']))
 if all(j.get('passed') for j in state['jobs']):
  a,b=state['jobs'];state['time_change_percent']=100*(a['mean_inference_seconds']/b['mean_inference_seconds']-1)
 publish();(out/'RUN_FINISHED').write_text(now()+'\n')
 (SOURCE/'RESULTS.zh-CN.md').write_text((out/'RESULTS.zh-CN.md').read_text()+f'\n原始目录：`{out.relative_to(ROOT)}`。\n')
 dump(SOURCE/'results.json',state)
if __name__=='__main__':main()
