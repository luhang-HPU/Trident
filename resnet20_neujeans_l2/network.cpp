#include "network_ops.h"
#include "legacy_s2c.h"
#include "encrypted_ops.h"
#include "execution_mode.h"
#include "infer_runtime.h"
#include "parameter_loader.h"
#include "plain_cnn.h"
#include "parallel_keys.h"
#include "rotation_plan.h"
#include <chrono>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <cmath>
#include <set>
#include <map>

using namespace std;
using namespace poseidon;
using namespace trident;
using namespace trident::neujeans;
using Clock=chrono::steady_clock;
namespace {
struct Reference {vector<PlainTensor> activation;vector<double> logits;};
Reference reference_network(const vector<double>& image,const ModelWeights&w,const FrozenRelu&fit) {
    Reference result;size_t index=0;
    auto conv=[&](const PlainTensor&x,int co,int stride) {
        auto i=index++;
        auto y=plain_convolution(x,co,stride,3,3,w.conv_weight.at(i),w.bn_running_var.at(i),w.bn_weight.at(i),1e-5);
        return plain_batch_norm(y,w.bn_bias.at(i),w.bn_running_mean.at(i),w.bn_running_var.at(i),w.bn_weight.at(i),1e-5,40);
    };
    auto relu=[&](PlainTensor x) {
        for(auto&v:x.values) {if(!isfinite(v)||abs(v)>1)throw runtime_error("reference exceeds frozen D31 bound");v=fit.evaluate(v);}
        result.activation.push_back(x);return x;
    };
    auto x=relu(conv(plain_input_tensor_from_image_slots(image),16,1));
    for(int stage=0;stage<3;++stage)for(int block=0;block<3;++block) {
        auto skip=x;int stride=stage>0&&block==0?2:1;
        auto y=relu(conv(x,16<<stage,stride));y=conv(y,16<<stage,1);
        if(stride==2)skip=plain_downsample_shortcut(skip);
        x=relu(plain_add(y,skip));
    }
    result.logits=plain_fully_connected(plain_average_pool(x,40),w.linear_weight,w.linear_bias,10,64);
    return result;
}
ConvSpec spec_for(const ModelWeights&w,unsigned index,unsigned ci=64,unsigned co=64) {
    ConvSpec s{ci,co,w.conv_weight.at(index),vector<double>(co)};
    for(unsigned c=0;c<co;++c) {
        const double gain=w.bn_weight.at(index)[c]/sqrt(w.bn_running_var.at(index)[c]+1e-5);
        for(unsigned i=0;i<ci*9;++i)s.weights[c*ci*9+i]*=gain;
        s.bias[c]=(w.bn_bias.at(index)[c]-w.bn_running_mean.at(index)[c]*gain)/40;
    }
    return s;
}
vector<complex<double>> decrypt_values(const Ciphertext&c,PoseidonRuntime&r) {
    Plaintext p;r.decryptor.decrypt(c,p);vector<complex<double>>v;r.encoder.decode(p,v);return v;
}
double elapsed(Clock::time_point t) {return chrono::duration<double>(Clock::now()-t).count();}
}

int main(int argc,char**argv) try {
    cout<<unitbuf<<setprecision(12);
    if(argc<3)throw invalid_argument("usage: resnet20_neujeans_l2 START END [--warmup 0|1] [--diagnostics]");
    const unsigned first=stoul(argv[1]),last=stoul(argv[2]);
    unsigned warmup=1;bool diagnostics=false;
    for(int a=3;a<argc;++a) {
        const string option=argv[a];
        if(option=="--diagnostics")diagnostics=true;
        else if(option=="--warmup"&&a+1<argc)warmup=stoul(argv[++a]);
        else throw invalid_argument("unknown option "+option);
    }
    if(first>last||warmup>1)throw invalid_argument("invalid image range/warmup");
    const auto root=filesystem::path(__FILE__).parent_path();filesystem::create_directories(root/"result");
    const auto stamp=to_string(chrono::duration_cast<chrono::milliseconds>(chrono::system_clock::now().time_since_epoch()).count());
    const auto weights=load_resnet20_parameters();const auto assets=resnet20_root()/"functional_params";
    const auto fit=FrozenRelu::load(assets/"relu_d31.txt");const TwoLevelPlan plan;
    cout<<"chain N=32768 dnum=4 q_count=18 max_level=17 tail_depth=15 output_level=2 application_depth=2 QP_budget=881\n";
    cout<<"Q_bits:";for(auto b:TwoLevelPlan::q_bits())cout<<' '<<b;cout<<"\nP_bits:";
    for(auto b:TwoLevelPlan::p_bits())cout<<' '<<b;cout<<'\n';
    auto runtime=make_two_level_runtime();resnet20_execution::set_optimized(true);
    resnet20_execution::set_inference_only(!diagnostics);
    auto encapsulation=make_shared<SparseEncapsulation>(runtime.context,runtime.secret_key);
    Layout layout(15,8);const auto prepare_start=Clock::now();
    cout<<"prepare dense_full_s2c expected_diagonals=16384\n";
    LegacyS2C legacy_s2c(runtime.context,runtime.encoder,fit.phase,resnet20_threads());
    BootstrapTail legacy_tail(runtime.context,runtime.encoder,plan,fit,assets/"carrier_k12_d31.txt",
        encapsulation,layout,64,resnet20_bootstrap_threads(),false);
    BootstrapTail cins_tail(runtime.context,runtime.encoder,plan,fit,assets/"carrier_k12_d31.txt",
        encapsulation,layout,64,resnet20_bootstrap_threads());
    vector<unique_ptr<ConvS2C>> convolutions,downsample;
    for(unsigned parity=0;parity<2;++parity) {
        cout<<"prepare stride_two parity_y="<<parity<<'\n';
        downsample.push_back(make_unique<ConvS2C>(runtime.context,runtime.encoder,layout,
            downsample_kernel(spec_for(weights,13,32,64),parity),fit.phase,1,resnet20_threads(),0,parity==0,
            downsample_repacking(layout,2,32,parity),parity==0?downsample_residual_sources(layout,32):vector<int>{}));
    }
    for(unsigned i=14;i<19;++i) {
        cout<<"prepare convolution="<<i<<" levels=2\n";
        convolutions.push_back(make_unique<ConvS2C>(runtime.context,runtime.encoder,layout,spec_for(weights,i),
            fit.phase,1,resnet20_threads(),0,i==15||i==17));
    }
    CinSHead head(runtime.context,runtime.encoder,layout,64,weights.linear_weight,weights.linear_bias,resnet20_threads());
    cout<<"prepare_seconds="<<elapsed(prepare_start)<<'\n';
    auto rotations=resnet20_rotation_plan(15,legacy_s2c.rotations());
    auto add_keys=[&](const vector<int>&v){rotations.insert(rotations.end(),v.begin(),v.end());};
    add_keys(legacy_tail.rotations());add_keys(cins_tail.rotations());add_keys(head.rotations());
    for(const auto&op:convolutions)add_keys(op->rotations());
    for(const auto&op:downsample)add_keys(op->rotations());
    sort(rotations.begin(),rotations.end());rotations.erase(unique(rotations.begin(),rotations.end()),rotations.end());
    cout<<"prepare_keys rotations="<<rotations.size()<<'\n';
    resnet20_parallel_galois_keys(runtime.context,runtime.secret_key,rotations,resnet20_threads(),runtime.galois_keys);
    cout<<"ready mode=two_level application_depth=2 alignment_drops=0 mock=0 plaintext_prefix=0\n";
    for(unsigned iteration=0;iteration<=last-first+warmup;++iteration) {
        const bool is_warmup=iteration<warmup;const unsigned image=is_warmup?first:first+iteration-warmup;
        if(image>last)break;
        const auto slots=read_image_slots(image,14,4,40);const auto expected=reference_network(slots,weights,fit);
        TensorCipher state(15,1,32,32,3,3,4,slots,runtime.encryptor,runtime.encoder,38,2);
        Ciphertext cins;unsigned calls=0,legacy_calls=0,neu_calls=0,conv_index=0;
        map<string,double> timing;
        auto inspect=[&](const Ciphertext&x,bool is_cins,const TensorCipher*old) {
            if(x.level()!=2)throw runtime_error("every activation must return L2");
            if(diagnostics) {
                auto actual=decrypt_values(x,runtime);const auto&target=expected.activation.at(calls);double error=0;
                for(int c=0;c<target.c;++c)for(int y=0;y<target.h;++y)for(int z=0;z<target.w;++z) {
                    const auto p=is_cins?layout.slot(c,y,z):legacy_slot(old->k(),old->h(),c,y,z);
                    error=max(error,abs(actual[p].real()-target.at(c,y,z)));
                }
                cout<<"diagnostic site="<<calls<<" max_error="<<error<<'\n';
                if(!isfinite(error)||error>.01)throw runtime_error("intermediate activation exceeds 0.01");
            }
            cout<<"activation site="<<calls++<<" route="<<(is_cins?"neujeans_l2":"legacy_l2")
                <<" application_levels=2 coefficient_level=0 output_level=2\n";
        };
        auto legacy_conv=[&](const TensorCipher&x,unsigned co,unsigned stride) {
            if(x.cipher().level()!=2)throw runtime_error("legacy convolution must enter at L2");
            const auto begin=Clock::now();const auto i=conv_index++;TensorCipher conv,bn;vector<Ciphertext>pool;
            multiplexed_convolution(x,conv,co,stride,3,3,weights.conv_weight.at(i),weights.bn_running_var.at(i),
                weights.bn_weight.at(i),1e-5,runtime.encoder,runtime.encryptor,*runtime.evaluator,runtime.galois_keys,pool);
            multiplexed_batch_norm(conv,bn,weights.bn_bias.at(i),weights.bn_running_mean.at(i),weights.bn_running_var.at(i),
                weights.bn_weight.at(i),1e-5,runtime.encoder,runtime.encryptor,*runtime.evaluator,40,false);
            if(bn.cipher().level()!=1)throw runtime_error("legacy convolution must end at L1");
            timing["legacy_convolution_bn"]+=elapsed(begin);return bn;
        };
        auto legacy_relu=[&](const TensorCipher&x) {
            auto begin=Clock::now();auto coefficient=legacy_s2c.evaluate(x.cipher(),runtime.galois_keys);
            timing["legacy_one_level_s2c"]+=elapsed(begin);begin=Clock::now();
            auto output=legacy_tail.evaluate(coefficient,runtime.relin_keys,runtime.galois_keys);
            timing["legacy_bootstrap_tail"]+=elapsed(begin);++legacy_calls;
            TensorCipher result(x.logn(),x.k(),x.h(),x.w(),x.c(),x.t(),x.p(),output);inspect(output,false,&result);return result;
        };
        auto new_relu=[&](Ciphertext coefficient,const Ciphertext*skip=nullptr) {
            const auto begin=Clock::now();if(skip)runtime.evaluator->add(coefficient,*skip,coefficient);
            auto result=cins_tail.evaluate(coefficient,runtime.relin_keys,runtime.galois_keys);
            timing["neujeans_bootstrap_tail"]+=elapsed(begin);++neu_calls;inspect(result,true,nullptr);return result;
        };
        const auto start=Clock::now();
        state=legacy_relu(legacy_conv(state,16,1));
        for(unsigned stage=0;stage<3;++stage)for(unsigned block=0;block<3;++block) {
            if(stage<2) {
                auto skip=state;const unsigned stride=stage>0&&block==0?2:1;
                auto branch=legacy_relu(legacy_conv(state,16U<<stage,stride));branch=legacy_conv(branch,16U<<stage,1);
                if(stride==2){TensorCipher temp;multiplexed_downsampling(skip,temp,*runtime.evaluator,runtime.galois_keys,runtime.encoder);skip=move(temp);}
                if(skip.cipher().level()>branch.cipher().level())runtime.evaluator->drop_modulus(skip.cipher(),skip.cipher(),branch.cipher().level());
                Ciphertext sum;runtime.evaluator->add(branch.cipher(),skip.cipher(),sum);branch.set_ciphertext(sum);state=legacy_relu(branch);
            } else if(block==0) {
                auto begin=Clock::now();Ciphertext skip;
                auto coefficient=downsample[0]->evaluate(state.cipher(),runtime.galois_keys,&skip);
                auto second=downsample[1]->evaluate(state.cipher(),runtime.galois_keys);
                runtime.evaluator->add(coefficient,second,coefficient);++conv_index;
                timing["neujeans_stride_two_and_shared_residual"]+=elapsed(begin);
                auto branch=new_relu(move(coefficient));begin=Clock::now();
                coefficient=convolutions[0]->evaluate(branch,runtime.galois_keys);++conv_index;
                timing["neujeans_convolution"]+=elapsed(begin);cins=new_relu(move(coefficient),&skip);
            } else {
                auto begin=Clock::now();Ciphertext skip;
                auto coefficient=convolutions[2*block-1]->evaluate(cins,runtime.galois_keys,&skip);++conv_index;
                timing["neujeans_convolution_and_shared_residual"]+=elapsed(begin);
                auto hidden=new_relu(move(coefficient));begin=Clock::now();
                coefficient=convolutions[2*block]->evaluate(hidden,runtime.galois_keys);++conv_index;
                timing["neujeans_convolution"]+=elapsed(begin);cins=new_relu(move(coefficient),&skip);
            }
        }
        const auto head_begin=Clock::now();auto output=head.evaluate(cins,runtime.galois_keys);
        timing["head"]+=elapsed(head_begin);const double inference=elapsed(start);
        if(calls!=19||conv_index!=19||legacy_calls!=13||neu_calls!=6||output.level()!=1)
            throw runtime_error("two-level network call count/level mismatch");
        const auto decoded=decrypt_values(output,runtime);vector<double>logits(10);double error=0;
        for(unsigned i=0;i<10;++i){logits[i]=decoded[i*layout.slice].real();if(!isfinite(logits[i]))throw runtime_error("nonfinite logits");error=max(error,abs(logits[i]-expected.logits[i]));}
        const unsigned prediction=max_element(logits.begin(),logits.end())-logits.begin();
        const unsigned plain_prediction=max_element(expected.logits.begin(),expected.logits.end())-expected.logits.begin();
        const bool passed=error<=.01&&prediction==plain_prediction;
        cout<<"image_done image="<<image<<" warmup="<<is_warmup<<" inference_seconds="<<inference
            <<" max_logit_error="<<error<<" encrypted_prediction="<<prediction<<" plain_prediction="<<plain_prediction<<" passed="<<passed<<'\n';
        for(const auto&[name,t]:timing)cout<<"profile "<<name<<" seconds="<<t<<'\n';
        ofstream result(root/"result"/("l2_"+stamp+"_image"+to_string(image)+(is_warmup?"_warmup":"")+".json"));
        result<<setprecision(17)<<"{\"mode\":\"two_level\",\"image\":"<<image<<",\"warmup\":"<<(is_warmup?"true":"false")
            <<",\"N\":32768,\"dnum\":4,\"q_count\":18,\"QP_budget\":881,\"application_levels\":2,\"alignment_drops\":0"
            <<",\"legacy_calls\":13,\"neujeans_calls\":6,\"output_level\":1,\"mock\":false,\"plaintext_prefix\":false"
            <<",\"timing_mode\":\""<<(diagnostics?"diagnostic":"encrypted_only")<<"\",\"inference_seconds\":"<<inference
            <<",\"prediction\":"<<prediction<<",\"plain_prediction\":"<<plain_prediction<<",\"max_logit_error\":"<<error
            <<",\"passed\":"<<(passed?"true":"false")<<",\"logits\":[";
        for(unsigned i=0;i<10;++i)result<<(i?",":"")<<logits[i];result<<"],\"plain_logits\":[";
        for(unsigned i=0;i<10;++i)result<<(i?",":"")<<expected.logits[i];result<<"],\"profile_seconds\":{";
        bool comma=false;for(const auto&[name,t]:timing){if(comma)result<<',';comma=true;result<<'\"'<<name<<"\":"<<t;}result<<"}}\n";
        if(!passed)throw runtime_error("whole-network 0.01 logits/prediction criterion failed");
    }
    cout<<"PASS whole_network=1 application_levels=2\n";return 0;
}catch(const exception&e){cerr<<"FAIL: "<<e.what()<<'\n';return 1;}
