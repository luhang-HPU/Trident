#include "network_ops.h"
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
    if(argc<3)throw invalid_argument("usage: resnet20_neujeans START END [--warmup 0|1] [--legacy-downsample] [--baseline] [--diagnostics]");
    const unsigned first=stoul(argv[1]),last=stoul(argv[2]);unsigned warmup=1;
    bool baseline=false,diagnostics=false,shared_residual=true,polyphase_downsample=true;
    for(int a=3;a<argc;++a) {
        string option=argv[a];
        if(option=="--baseline")baseline=true;
        else if(option=="--diagnostics")diagnostics=true;
        else if(option=="--independent-residual")shared_residual=false;
        else if(option=="--polyphase-downsample")polyphase_downsample=true;
        else if(option=="--legacy-downsample")polyphase_downsample=false;
        else if(option=="--warmup" && a+1<argc)warmup=stoul(argv[++a]);
        else throw invalid_argument("unknown option "+option);
    }
    if(first>last||warmup>1)throw invalid_argument("invalid image range/warmup");
    if(baseline)polyphase_downsample=false;
    if(polyphase_downsample&&(!shared_residual||baseline))throw invalid_argument("polyphase requires shared hybrid residual");
    const auto root=filesystem::path(__FILE__).parent_path();filesystem::create_directories(root/"result");
    const auto stamp=to_string(chrono::duration_cast<chrono::milliseconds>(chrono::system_clock::now().time_since_epoch()).count());
    const auto weights=load_resnet20_parameters();const auto assets=resnet20_root()/"functional_params";
    auto fit=FrozenRelu::load(assets/"relu_d31.txt");
    FunctionalBootstrapPlan functional_plan;
    auto plan=default_poseidon_plan();plan.functional_relu=true;plan.optimized=true;plan.logN=15;plan.log_slots=14;
    plan.init_p=4;plan.secret_hamming_weight=0;plan.log_scale=38;plan.convolution_levels=1;
    plan.remaining_level=3;plan.relu_levels=0;plan.boot_level=15;plan.functional_plan=functional_plan;
    plan.logq_chain=functional_plan.modulus_bits();
    cout<<"chain q_count=19 max_level=18 tail_depth=15 output_level=3 required_application_levels=3 "
          "candidate_q17_output_level=1 candidate_q17_feasible=0\n";
    auto runtime=make_poseidon_runtime(plan);resnet20_execution::set_optimized(true);
    auto encapsulation=make_shared<SparseEncapsulation>(runtime.context,runtime.secret_key);
    PreparedFunctionalBootstrap ordinary(runtime.context,runtime.encoder,functional_plan,fit,assets/"carrier_k12_d31.txt");
    ordinary.set_sparse_encapsulation(encapsulation);ordinary.enable_parallel_dft(resnet20_bootstrap_threads());
    Layout layout(15,8);vector<unique_ptr<ConvS2C>> convolutions;
    vector<unique_ptr<ConvS2C>> downsample;
    unique_ptr<BootstrapTail> tail;unique_ptr<SkipS2C> entry_skip,identity_skip;unique_ptr<CinSHead> head;
    auto prepare_start=Clock::now();
    if(!baseline) {
        if(polyphase_downsample)for(unsigned parity=0;parity<2;++parity) {
            cout<<"prepare stride_two parity_y="<<parity<<'\n';
            downsample.push_back(make_unique<ConvS2C>(runtime.context,runtime.encoder,layout,
                downsample_kernel(spec_for(weights,13,32,64),parity),fit.phase,1,resnet20_threads(),0,parity==0,
                downsample_repacking(layout,2,32,parity),parity==0?downsample_residual_sources(layout,32):vector<int>{}));
        }
        for(unsigned i=14;i<19;++i) {
            cout<<"prepare convolution="<<i<<" legacy_bridge="<<(i==14)<<'\n';
            convolutions.push_back(make_unique<ConvS2C>(runtime.context,runtime.encoder,layout,spec_for(weights,i),
                fit.phase,1,resnet20_threads(),i==14&&!polyphase_downsample?4:0,shared_residual&&(i==15||i==17)));
        }
        cout<<"prepare legacy downsample residual bridge\n";
        if(!polyphase_downsample)entry_skip=make_unique<SkipS2C>(runtime.context,runtime.encoder,layout,64,fit.phase,resnet20_threads(),true);
        cout<<"prepare CinS identity residual and head\n";
        if(!shared_residual)identity_skip=make_unique<SkipS2C>(runtime.context,runtime.encoder,layout,64,fit.phase,resnet20_threads());
        head=make_unique<CinSHead>(runtime.context,runtime.encoder,layout,64,weights.linear_weight,weights.linear_bias,resnet20_threads());
        tail=make_unique<BootstrapTail>(runtime.context,runtime.encoder,functional_plan,fit,assets/"carrier_k12_d31.txt",
            encapsulation,layout,64,resnet20_bootstrap_threads());
    }
    cout<<"prepare_seconds="<<elapsed(prepare_start)<<'\n';
    auto rotations=resnet20_rotation_plan(15,ordinary.rotations());
    auto add_keys=[&](const vector<int>&v){rotations.insert(rotations.end(),v.begin(),v.end());};
    for(const auto&op:convolutions)add_keys(op->rotations());
    for(const auto&op:downsample)add_keys(op->rotations());
    if(!baseline) {if(entry_skip)add_keys(entry_skip->rotations());if(identity_skip)add_keys(identity_skip->rotations());add_keys(head->rotations());add_keys(tail->rotations());}
    sort(rotations.begin(),rotations.end());rotations.erase(unique(rotations.begin(),rotations.end()),rotations.end());
    cout<<"prepare_keys rotations="<<rotations.size()<<'\n';
    resnet20_parallel_galois_keys(runtime.context,runtime.secret_key,rotations,resnet20_threads(),runtime.galois_keys);
    cout<<"ready mode="<<(baseline?"baseline":"hybrid")<<" encrypted_layout_conversion=1 mock=0 plaintext_prefix=0\n";
    bool all_passed=true;
    for(unsigned iteration=0;iteration<=last-first+warmup;++iteration) {
        const bool is_warmup=iteration<warmup;const unsigned image=is_warmup?first:first+iteration-warmup;
        if(image>last)break;
        auto image_slots=read_image_slots(image,14,4,40);const auto expected=reference_network(image_slots,weights,fit);
        TensorCipher state(15,1,32,32,3,3,4,image_slots,runtime.encryptor,runtime.encoder,38,3);
        Ciphertext cins;unsigned calls=0,neu_calls=0,legacy_calls=0,conv_index=0;
        map<string,double> timing;
        auto inspect=[&](const Ciphertext&x,bool is_cins,const TensorCipher*old) {
            if(diagnostics) {
                auto slots=decrypt_values(x,runtime);const auto& target=expected.activation.at(calls);
                double error=0;
                for(int c=0;c<target.c;++c)for(int y=0;y<target.h;++y)for(int z=0;z<target.w;++z) {
                    auto p=is_cins?layout.slot(c,y,z):legacy_slot(old->k(),old->h(),c,y,z);
                    error=max(error,abs(slots[p].real()-target.at(c,y,z)));
                }
                cout<<"diagnostic site="<<calls<<" error="<<error<<'\n';
                if(!isfinite(error)||error>.01)throw runtime_error("intermediate activation exceeds 0.01");
            }
            cout<<"activation site="<<calls++<<" route="<<(is_cins?"neujeans":"legacy")<<" output_level="<<x.level()<<'\n';
        };
        auto legacy_conv=[&](const TensorCipher&x,unsigned co,unsigned stride) {
            const auto started=Clock::now();
            const auto i=conv_index++;TensorCipher conv,bn;vector<Ciphertext>pool;
            multiplexed_convolution(x,conv,co,stride,3,3,weights.conv_weight.at(i),weights.bn_running_var.at(i),
                weights.bn_weight.at(i),1e-5,runtime.encoder,runtime.encryptor,*runtime.evaluator,runtime.galois_keys,pool);
            multiplexed_batch_norm(conv,bn,weights.bn_bias.at(i),weights.bn_running_mean.at(i),weights.bn_running_var.at(i),
                weights.bn_weight.at(i),1e-5,runtime.encoder,runtime.encryptor,*runtime.evaluator,40,false);
            if(x.cipher().level()!=3||bn.cipher().level()!=2)throw runtime_error("legacy convolution level mismatch");
            timing["legacy_convolution_bn"]+=elapsed(started);
            return bn;
        };
        auto legacy_relu=[&](const TensorCipher&x) {
            const auto started=Clock::now();
            Ciphertext output;ordinary.evaluate(x.cipher(),output,*runtime.evaluator,runtime.relin_keys,runtime.galois_keys);
            timing["legacy_bootstrap"]+=elapsed(started);
            TensorCipher result(x.logn(),x.k(),x.h(),x.w(),x.c(),x.t(),x.p(),output);++legacy_calls;
            inspect(output,false,&result);return result;
        };
        auto new_relu=[&](Ciphertext coefficient,const Ciphertext*skip=nullptr) {
            const auto started=Clock::now();
            if(skip)runtime.evaluator->add(coefficient,*skip,coefficient);
            auto result=tail->evaluate(coefficient,runtime.relin_keys,runtime.galois_keys);++neu_calls;
            timing["neujeans_bootstrap"]+=elapsed(started);
            inspect(result,true,nullptr);return result;
        };
        auto start=Clock::now();
        state=legacy_relu(legacy_conv(state,16,1));
        for(unsigned stage=0;stage<3;++stage)for(unsigned block=0;block<3;++block) {
            if(stage<2 || baseline) {
                auto skip=state;const unsigned stride=stage>0&&block==0?2:1;
                auto branch=legacy_relu(legacy_conv(state,16U<<stage,stride));branch=legacy_conv(branch,16U<<stage,1);
                if(stride==2) {TensorCipher temp;multiplexed_downsampling(skip,temp,*runtime.evaluator,runtime.galois_keys,runtime.encoder);skip=move(temp);}
                if(skip.cipher().level()>branch.cipher().level())runtime.evaluator->drop_modulus(skip.cipher(),skip.cipher(),branch.cipher().level());
                Ciphertext sum;runtime.evaluator->add(branch.cipher(),skip.cipher(),sum);
                branch.set_ciphertext(sum);state=legacy_relu(branch);
            } else if(block==0) {
                Ciphertext branch,skip;auto started=Clock::now();
                if(polyphase_downsample) {
                    auto coefficient=downsample[0]->evaluate(state.cipher(),runtime.galois_keys,&skip);
                    auto second=downsample[1]->evaluate(state.cipher(),runtime.galois_keys);
                    runtime.evaluator->add(coefficient,second,coefficient);++conv_index;
                    timing["neujeans_stride_two_and_shared_residual"]+=elapsed(started);
                    branch=new_relu(move(coefficient));
                } else {
                    branch=legacy_relu(legacy_conv(state,64,2)).cipher();
                    started=Clock::now();skip=entry_skip->evaluate(state.cipher(),runtime.galois_keys);
                    timing["entry_residual"]+=elapsed(started);
                }
                started=Clock::now();
                auto coefficient=convolutions.at(0)->evaluate(branch,runtime.galois_keys);++conv_index;
                timing["neujeans_convolution"]+=elapsed(started);
                cins=new_relu(move(coefficient),&skip);
            } else {
                Ciphertext skip;auto started=Clock::now();
                if(!shared_residual)skip=identity_skip->evaluate(cins,runtime.galois_keys);
                timing["independent_identity_residual"]+=elapsed(started);started=Clock::now();
                auto coefficient=convolutions.at(2*block-1)->evaluate(cins,runtime.galois_keys,shared_residual?&skip:nullptr);++conv_index;
                timing["neujeans_convolution_and_shared_residual"]+=elapsed(started);
                auto hidden=new_relu(move(coefficient));
                started=Clock::now();
                coefficient=convolutions.at(2*block)->evaluate(hidden,runtime.galois_keys);++conv_index;
                timing["neujeans_convolution"]+=elapsed(started);
                cins=new_relu(move(coefficient),&skip);
            }
        }
        Ciphertext output;
        const auto head_started=Clock::now();
        if(baseline) {
            TensorCipher pool,logits;ostringstream unused;
            averagepooling_scale(state,pool,*runtime.evaluator,runtime.galois_keys,40,runtime.encoder,runtime.decryptor,unused);
            matrix_multiplication(pool,logits,weights.linear_weight,weights.linear_bias,10,64,*runtime.evaluator,runtime.galois_keys,runtime.encoder);
            output=logits.cipher();
        } else output=head->evaluate(cins,runtime.galois_keys);
        timing["head"]+=elapsed(head_started);
        const double inference=elapsed(start);
        if(calls!=19||conv_index!=19||neu_calls!=(baseline?0:polyphase_downsample?6:5)||
           legacy_calls!=(baseline?19:polyphase_downsample?13:14)||output.level()!=(baseline?1:2))
            throw runtime_error("whole-network call count/level mismatch");
        auto decoded=decrypt_values(output,runtime);vector<double> logits(10);double error=0;
        for(unsigned i=0;i<10;++i) {logits[i]=decoded[baseline?i:i*layout.slice].real();if(!isfinite(logits[i]))throw runtime_error("nonfinite logits");error=max(error,abs(logits[i]-expected.logits[i]));}
        const unsigned prediction=max_element(logits.begin(),logits.end())-logits.begin();
        const unsigned plain_prediction=max_element(expected.logits.begin(),expected.logits.end())-expected.logits.begin();
        const bool passed=error<=.01&&prediction==plain_prediction;all_passed&=passed;
        cout<<"image_done image="<<image<<" warmup="<<is_warmup<<" inference_seconds="<<inference
            <<" max_logit_error="<<error<<" encrypted_prediction="<<prediction<<" plain_prediction="<<plain_prediction
            <<" legacy_calls="<<legacy_calls<<" neujeans_calls="<<neu_calls<<" passed="<<passed<<'\n';
        for(const auto&[name,seconds]:timing)cout<<"profile "<<name<<" seconds="<<seconds<<'\n';
        ofstream result(root/"result"/(string(baseline?"baseline_":"hybrid_")+stamp+"_image"+to_string(image)+(is_warmup?"_warmup":"")+".json"));
        result<<setprecision(17)<<"{\"image\":"<<image<<",\"warmup\":"<<(is_warmup?"true":"false")
            <<",\"mode\":\""<<(baseline?"baseline":"hybrid")<<"\",\"timing_mode\":\""<<(diagnostics?"diagnostic":"encrypted_only")
            <<"\",\"inference_seconds\":"<<inference<<",\"max_logit_error\":"<<error<<",\"prediction\":"<<prediction
            <<",\"plain_prediction\":"<<plain_prediction<<",\"label\":"<<read_image_label(image)
            <<",\"neujeans_calls\":"<<neu_calls<<",\"legacy_calls\":"<<legacy_calls<<",\"output_level\":"<<output.level()<<",\"mock\":false,\"plaintext_prefix\":false,\"passed\":"<<(passed?"true":"false")<<",\"logits\":[";
        for(unsigned i=0;i<10;++i)result<<(i?",":"")<<logits[i];result<<"],\"plain_logits\":[";
        for(unsigned i=0;i<10;++i)result<<(i?",":"")<<expected.logits[i];
        result<<"],\"shared_residual\":"<<(shared_residual?"true":"false")
              <<",\"polyphase_downsample\":"<<(polyphase_downsample?"true":"false")<<",\"profile_seconds\":{";
        bool comma=false;for(const auto&[name,seconds]:timing){if(comma)result<<',';comma=true;result<<'\"'<<name<<"\":"<<seconds;}
        result<<"}}\n";
        if(!passed)throw runtime_error("whole-network 0.01 logits/prediction criterion failed");
    }
    cout<<"PASS whole_network="<<all_passed<<'\n';return all_passed?0:1;
}catch(const exception&e){cerr<<"FAIL: "<<e.what()<<'\n';return 1;}
