#include "backend.h"
#include "plain_cnn.h"
#include "encrypted_ops.h"
#include "final_logits.h"
#include "execution_mode.h"
#include "parallel_utils.h"
#include <algorithm>
#include <chrono>
#include <cmath>
#include <iostream>
#include <set>

using namespace std;
using namespace poseidon;
using namespace trident::neujeans18;
int main(int argc,char**argv) try {
    cout<<unitbuf;
    const unsigned image=argc>1?stoul(argv[1]):0;
    auto w=load_resnet18_parameters();
    auto profile=FunctionalReluProfile::load(resnet18_root()/"functional_profiles/distribution_d31/profile.txt");
    unsigned ci=0,site=0;
    auto conv=[&](const PlainTensor&x,unsigned co,unsigned stride,unsigned kernel,unsigned i) {
        auto y=plain_convolution(x,co,stride,kernel,kernel,w.conv_weight.at(i),w.bn_running_var.at(i),w.bn_weight.at(i),kBatchNormEpsilon);
        return plain_batch_norm(y,w.bn_bias.at(i),w.bn_running_mean.at(i),w.bn_running_var.at(i),w.bn_weight.at(i),kBatchNormEpsilon,kResNet18Boundary);
    };
    auto relu=[&](PlainTensor x) {
        const auto& cfg=profile->sites.at(site++);
        for(auto&v:x.values)v=cfg.fit->evaluate(v,cfg.bound);
        return x;
    };
    cout<<"reference_prefix image="<<image<<'\n';
    PlainTensor x(224,224,3,read_plain_image_values(image,kResNet18Boundary));
    x=relu(conv(x,64,2,7,ci++));x=plain_average_pool2d(x,3,2,1);
    for(unsigned stage=0;stage<4;++stage)for(unsigned block=0;block<2;++block) {
        if(stage==3&&block==1)break;
        auto skip=x;const unsigned stride=stage>0&&block==0?2:1,co=64U<<stage;
        auto y=relu(conv(x,co,stride,3,ci++));y=conv(y,co,1,3,ci++);
        if(stride==2) {
            const auto i=stage-1;
            skip=plain_convolution(skip,co,2,1,1,w.downsample_weight.at(i),w.downsample_bn_running_var.at(i),w.downsample_bn_weight.at(i),kBatchNormEpsilon);
            skip=plain_batch_norm(skip,w.downsample_bn_bias.at(i),w.downsample_bn_running_mean.at(i),w.downsample_bn_running_var.at(i),w.downsample_bn_weight.at(i),kBatchNormEpsilon,kResNet18Boundary);
        }
        x=relu(plain_add(y,skip));
    }
    if(ci!=15||site!=15||x.h!=7||x.c!=512)throw runtime_error("reference prefix topology mismatch");
    auto y=relu(conv(x,512,1,3,ci++));y=conv(y,512,1,3,ci++);y=relu(plain_add(y,x));
    auto plain_pool=plain_average_pool(y,kResNet18Boundary);
    auto reference=plain_fully_connected(plain_pool,w.linear_weight,w.linear_bias,1000,512);
    const auto pred=distance(reference.begin(),max_element(reference.begin(),reference.end()));
    cout<<"reference_ready prediction="<<pred<<" convs="<<ci<<" sites="<<site<<'\n';
    auto plan=functional_poseidon_plan(4,31);auto r=make_poseidon_runtime(plan,false);
    const unsigned workers=resnet18_parallel_thread_count(64);
    cout<<"prepare_actual_N65536_C512_backend\n";
    LastBlock operation(r,w,*profile,workers);
    auto rotations=operation.rotations();auto fc_steps=fully_connected_bsgs_rotation_steps(1000,512,r.slot_count);
    rotations.insert(rotations.end(),fc_steps.begin(),fc_steps.end());sort(rotations.begin(),rotations.end());
    rotations.erase(unique(rotations.begin(),rotations.end()),rotations.end());
    KeyGenerator keys(r.context,r.secret_key);keys.create_relin_keys(r.relin_keys);
    cout<<"prepare_keys rotations="<<rotations.size()<<'\n';
    keys.create_galois_keys(rotations,r.galois_keys);
    auto fc=prepare_fully_connected_bsgs_plain_plan(w.linear_weight,w.linear_bias,1000,512,16,
        r.context.crt_context()->parms_id_map().at(2),r.scale,r.context.crt_context()->parms_id_map().at(1),r.encoder);
    vector<complex<double>> slots(r.slot_count,0);
    for(unsigned c=0;c<512;++c)for(unsigned yy=0;yy<7;++yy)for(unsigned xx=0;xx<7;++xx) {
        const unsigned local=c%256;
        const unsigned index=(c/256)*12544+(yy*16+local/16)*112+xx*16+local%16;
        slots[index]=x.at(c,yy,xx);
    }
    Plaintext p;r.encoder.encode(slots,r.context.crt_context()->parms_id_map().at(4),r.scale,p);
    Ciphertext input;r.encryptor.encrypt(p,input);
    auto decode=[&](const Ciphertext&ct){Plaintext pt;r.decryptor.decrypt(ct,pt);vector<complex<double>>v;r.encoder.decode(pt,v);return v;};
    const auto start=chrono::steady_clock::now();auto pooled=operation.evaluate(input,cout);
    auto decoded_pool=decode(pooled);double pool_error=0;
    for(unsigned c=0;c<512;++c)pool_error=max(pool_error,abs(decoded_pool[c].real()-plain_pool.values[c]));
    TensorCipher pooled_tensor(16,1,1,1,512,512,1,pooled),logits;
    matrix_multiplication(pooled_tensor,logits,fc,*r.evaluator,r.galois_keys,r.encoder);
    auto decoded=decode(logits.cipher());double error=0;int actual=0;
    for(unsigned i=0;i<1000;++i) {
        if(!isfinite(decoded[i].real()))throw runtime_error("nonfinite encrypted logit");
        error=max(error,abs(decoded[i].real()-reference[i]));
        if(decoded[i].real()>decoded[actual].real())actual=i;
    }
    cout<<"last_block_probe: image="<<image<<" plain_prediction="<<pred<<" encrypted_prediction="<<actual
        <<" max_logit_error="<<error<<" pooled_error="<<pool_error
        <<" validation_wall_seconds="<<chrono::duration<double>(chrono::steady_clock::now()-start).count()<<'\n';
    if(error>.01||actual!=pred)throw runtime_error("actual 512-channel residual/head validation failed");
    cout<<"PASS actual_N65536_C512_D31_1000_logits\n";return 0;
}catch(const exception&e){cerr<<"FAIL "<<e.what()<<'\n';return 1;}
