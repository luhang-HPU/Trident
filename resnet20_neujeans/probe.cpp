#include "conv_s2c.h"
#include "encrypted_ops.h"
#include "execution_mode.h"
#include "parameter_loader.h"
#include "infer_config.h"
#include "plain_cnn.h"
#include "rotation_plan.h"
#include "parallel_keys.h"
#include "poseidon/factory/poseidon_factory.h"
#include <chrono>
#include <iomanip>
#include <iostream>
#include <set>

using namespace poseidon;
using namespace trident;
using namespace trident::neujeans;
using namespace std;
using Clock=chrono::steady_clock;
double seconds(Clock::time_point start) {return chrono::duration<double>(Clock::now()-start).count();}
void require(bool ok,const char* message) {if(!ok)throw runtime_error(message);}

size_t old_slot(int k,int h,int c,int y,int x) {
    return size_t(k*k*h*h*(c/(k*k))+k*h*(k*y+(c%(k*k))/k)+k*x+c%k);
}
void inverse_transform(vector<complex<double>>& x) {
    for(size_t m=x.size();m>=2;m/=2) {
        unsigned p=1;
        for(size_t j=0;j<m/2;++j) {
            auto root=polar(1.0,2*acos(-1.0)*p/(4*m));
            for(size_t a=0;a<x.size();a+=m) {
                auto u=x[a+j],v=x[a+j+m/2];x[a+j]=(u+v)*.5;x[a+j+m/2]=(u-v)*.5/root;
            }
            p=(p*5)&(4*m-1);
        }
    }
}

// Real model input at stage3.block1.conv1, with unchanged frozen D31 targets.
pair<PlainTensor,ConvSpec> model_layer(size_t image,const FrozenRelu& fit) {
    auto weights=load_resnet20_parameters();
    auto x=plain_input_tensor_from_image_slots(read_image_slots(image,14,4,40));
    size_t conv=0,bn=0;
    auto activate=[&](PlainTensor t){for(auto&v:t.values){require(isfinite(v)&&abs(v)<=1,"model exceeds frozen bound");v=fit.evaluate(v);}return t;};
    auto layer=[&](const PlainTensor& in,int co,int stride) {
        const auto current_bn=bn++;
        auto y=plain_convolution(in,co,stride,3,3,weights.conv_weight.at(conv++),
            weights.bn_running_var.at(current_bn),weights.bn_weight.at(current_bn),1e-5);
        return plain_batch_norm(y,weights.bn_bias.at(current_bn),weights.bn_running_mean.at(current_bn),
            weights.bn_running_var.at(current_bn),weights.bn_weight.at(current_bn),1e-5,40);
    };
    x=activate(layer(x,16,1));
    for(int stage=0;stage<3;++stage) for(int block=0;block<3;++block) {
        if(stage==2 && block==1) {
            ConvSpec s{64,64,weights.conv_weight.at(conv),vector<double>(64)};
            for(unsigned o=0;o<64;++o) {
                const auto a=weights.bn_weight.at(bn)[o]/sqrt(weights.bn_running_var.at(bn)[o]+1e-5);
                for(unsigned i=0;i<64*9;++i)s.weights[o*64*9+i]*=a;
                s.bias[o]=(weights.bn_bias.at(bn)[o]-weights.bn_running_mean.at(bn)[o]*a)/40;
            }
            return {x,s};
        }
        auto shortcut=x;const int stride=stage>0&&block==0?2:1;
        auto y=activate(layer(x,16<<stage,stride));y=layer(y,16<<stage,1);
        if(stride==2)shortcut=plain_downsample_shortcut(shortcut);
        x=activate(plain_add(y,shortcut));
    }
    throw logic_error("missing model layer");
}

int main(int argc,char**argv) try {
    cout<<unitbuf<<setprecision(12);
    unsigned logn=10,h=2,ci=3,co=5,iterations=2;bool chain=false,legacy_input=false;int image=-1;
    for(int a=1;a<argc;++a) {
        string arg=argv[a];if(arg=="--chain"){chain=true;continue;}
        if(arg=="--legacy-input"){legacy_input=true;continue;}
        require(a+1<argc,"missing argument value");unsigned v=stoul(argv[++a]);
        if(arg=="--log-n")logn=v;else if(arg=="--height")h=v;
        else if(arg=="--in-channels")ci=v;else if(arg=="--out-channels")co=v;
        else if(arg=="--iterations")iterations=v;else if(arg=="--model-image")image=int(v);
        else throw invalid_argument("unknown argument: "+arg);
    }
    require(iterations>=1&&iterations<=10,"iterations must be 1..10");
    const auto assets=resnet20_root()/"functional_params";
    auto fit=FrozenRelu::load(assets/"relu_d31.txt");
    PlainTensor input;ConvSpec spec;
    if(image>=0) {require(logn==15,"model probe requires N32768");tie(input,spec)=model_layer(image,fit);h=8;ci=co=64;}
    else {
        input=PlainTensor(h,h,ci);spec=ConvSpec{ci,co,vector<double>(9*ci*co),vector<double>(co)};
        for(size_t i=0;i<input.values.size();++i)input.values[i]=.01*sin(i*.137+1);
        // Include boundaries and a nonzero affine offset in every case.
        input.values.front()=.05;input.values.back()=-.04;
        for(size_t i=0;i<spec.weights.size();++i)spec.weights[i]=.03*sin(i*.17+1);
        for(unsigned o=0;o<co;++o)spec.bias[o]=.003*cos(o+1);
    }
    Layout layout(logn,h);require(!chain || ci==co,"chain requires equal channel counts");
    require(!chain||!legacy_input,"legacy-input conversion is tested separately from CinS chaining");
    PoseidonFactory::get_instance()->set_device_type(DEVICE_SOFTWARE);
    ParametersLiteral params(CKKS,logn,logn-1,38,0,0,0,{}, {},logn==15?sec_level_type::tc128:sec_level_type::none);
    params.set_log_modulus(resnet20_dnum4::q_bits(),resnet20_dnum4::p_bits());
    auto context=PoseidonFactory::get_instance()->create_poseidon_context(params);
    auto evaluator=unique_ptr<EvaluatorCkksBase>(PoseidonFactory::get_instance()->create_ckks_evaluator(context));
    CKKSEncoder encoder(context);
    KeyGenerator generator(context,sample_main_ternary_key(context));PublicKey pk;generator.create_public_key(pk);
    RelinKeys relin;generator.create_relin_keys(relin);Encryptor encryptor(context,pk);Decryptor decryptor(context,generator.secret_key());
    const double scale=exp2(38),q0=double(context.parameters_literal()->q().front().value());
    const unsigned workers=resnet20_threads();
    auto start=Clock::now();ConvS2C operation(context,encoder,layout,spec,fit.phase,1,workers,legacy_input?(image>=0?4:1):0);
    FunctionalBootstrapPlan plan;
    auto encapsulation=make_shared<SparseEncapsulation>(context,generator.secret_key());
    BootstrapTail tail(context,encoder,plan,fit,assets/"carrier_k12_d31.txt",encapsulation,layout,co,resnet20_bootstrap_threads());
    PreparedFunctionalBootstrap baseline_boot(context,encoder,plan,fit,assets/"carrier_k12_d31.txt");
    baseline_boot.set_sparse_encapsulation(encapsulation);baseline_boot.enable_parallel_dft(resnet20_bootstrap_threads());
    cout<<"prepare_seconds="<<seconds(start)<<" logN="<<logn<<" QP=881 dnum=4 output_level=0 merged_diagonals="<<operation.merged_diagonals()<<" max_channel_diagonals="<<layout.channels_per_cipher<<'\n';
    auto rotations=resnet20_rotation_plan(logn,baseline_boot.rotations(),logn==15?32:8);
    auto add=[&](const vector<int>&v){rotations.insert(rotations.end(),v.begin(),v.end());};add(operation.rotations());add(tail.rotations());
    sort(rotations.begin(),rotations.end());rotations.erase(unique(rotations.begin(),rotations.end()),rotations.end());
    GaloisKeys keys;start=Clock::now();resnet20_parallel_galois_keys(context,generator.secret_key(),rotations,workers,keys);
    cout<<"key_seconds="<<seconds(start)<<" rotations="<<rotations.size()<<'\n';
    const auto ids=context.crt_context()->parms_id_map();
    auto encrypt=[&](const vector<complex<double>>&v){Plaintext p;encoder.encode(v,ids.at(3),scale,p);Ciphertext c;encryptor.encrypt(p,c);return c;};
    auto decode=[&](const Ciphertext&c){Plaintext p;decryptor.decrypt(c,p);vector<complex<double>>v;encoder.decode(p,v);return v;};
    auto oracle=[&](const PlainTensor&x){auto y=plain_convolution(x,co,1,3,3,spec.weights,vector<double>(co,1),vector<double>(co,sqrt(1+1e-5)),1e-5);for(unsigned o=0;o<co;++o)for(unsigned i=0;i<h*h;++i)y.values[o*h*h+i]+=spec.bias[o];return y;};
    auto expected=oracle(input);auto activated=expected;
    for(auto&v:activated.values){require(abs(v)<=1,"reference exceeds functional range");v=fit.evaluate(v);}
    auto packed=layout.pack(input.values,ci);
    // Deliberately dirty padding, as happens after a D31 refresh. Folding the
    // input mask into S2C1 must prevent it from leaking into valid pixels.
    auto mask=layout.mask(ci);for(size_t i=0;i<packed.size();++i)if(!mask[i])packed[i]=fit.evaluate(0);
    if(legacy_input) {
        const unsigned k=image>=0?4:1,n=packed.size(),t=(ci+k*k-1)/(k*k);unsigned replicas=1;
        while(2*replicas*k*k*h*h*t<=n)replicas*=2;
        fill(packed.begin(),packed.end(),complex<double>{});
        for(unsigned c=0;c<ci;++c)for(unsigned y=0;y<h;++y)for(unsigned x=0;x<h;++x)
            for(unsigned r=0;r<replicas;++r)packed[r*(n/replicas)+old_slot(k,h,c,y,x)]=input.values[(c*h+y)*h+x];
    }
    auto encrypted=encrypt(packed);
    // Check the signed linear convolution directly, before the ReLU target
    // could hide a wrong negative preactivation. Decryption is test-only.
    auto coefficient_check=operation.evaluate(encrypted,keys);
    Plaintext coefficient_plain;decryptor.decrypt(coefficient_check,coefficient_plain);
    // The diagnostic decoder rejects scale 2^38 at a single 38-bit q0. Decode
    // in half-scale units and divide the decoded values by two; ciphertext,
    // model values and production evaluation are unchanged.
    coefficient_plain.scale() *= .5;
    vector<complex<double>> coefficient_slots;encoder.decode(coefficient_plain,coefficient_slots);
    for(auto&v:coefficient_slots)v*=.5;
    inverse_transform(coefficient_slots);
    const double stc_gain=q0/scale*fit.phase;
    double linear_error=0;
    for(unsigned c=0;c<co;++c)for(unsigned y=0;y<h;++y)for(unsigned x=0;x<h;++x)
        linear_error=max(linear_error,abs(coefficient_slots[layout.slot(c,y,x)]/stc_gain-
            complex<double>(expected.values[(c*h+y)*h+x],0)));
    cout<<"linear_oracle_error="<<linear_error<<" coefficient_output_level="<<coefficient_check.level()<<'\n';
    require(linear_error<1e-3,"signed convolution/S2C oracle mismatch");
    const int k=image>=0?4:1,t=(ci+k*k-1)/(k*k);unsigned replicas=1,n=1U<<(logn-1);
    while(2*replicas*k*k*h*h*t<=n)replicas*=2;
    vector<complex<double>> old(n);
    for(unsigned c=0;c<ci;++c)for(unsigned y=0;y<h;++y)for(unsigned x=0;x<h;++x)
        for(unsigned r=0;r<replicas;++r)old[r*(n/replicas)+old_slot(k,h,c,y,x)]=input.values[(c*h+y)*h+x];
    TensorCipher old_input(logn,k,h,h,ci,t,replicas,encrypt(old));
    resnet20_execution::set_optimized(true);
    double max_error=0, max_baseline_difference=0,new_sum=0,old_sum=0;
    Ciphertext last;
    // One excluded warmup, then paired alternating baseline/new measurements.
    for(unsigned repeat=0;repeat<=iterations;++repeat) {
        vector<double> result_new,result_old;double new_time=0,old_time=0;
        auto run_new=[&]{auto begin=Clock::now();auto coeff=operation.evaluate(encrypted,keys);last=tail.evaluate(coeff,relin,keys);new_time=seconds(begin);result_new=layout.unpack(decode(last),co);};
        auto run_old=[&]{auto begin=Clock::now();TensorCipher conv;vector<Ciphertext> pool;
            multiplexed_convolution(old_input,conv,co,1,3,3,spec.weights,vector<double>(co,1),vector<double>(co,sqrt(1+1e-5)),1e-5,encoder,encryptor,*evaluator,keys,pool);
            vector<double> bias(n);for(unsigned c=0;c<co;++c)for(unsigned y=0;y<h;++y)for(unsigned x=0;x<h;++x)for(int r=0;r<conv.p();++r)bias[r*(n/conv.p())+old_slot(k,h,c,y,x)]=spec.bias[c];
            Plaintext p;encoder.encode(bias,conv.cipher().parms_id(),scale,p);evaluator->add_plain(conv.cipher(),p,conv.cipher());
            Ciphertext output;baseline_boot.evaluate(conv.cipher(),output,*evaluator,relin,keys);old_time=seconds(begin);auto slots=decode(output);
            result_old.resize(co*h*h);for(unsigned c=0;c<co;++c)for(unsigned y=0;y<h;++y)for(unsigned x=0;x<h;++x)result_old[(c*h+y)*h+x]=slots[old_slot(k,h,c,y,x)].real();};
        if(repeat%2){run_new();run_old();}else{run_old();run_new();}
        double error=0,diff=0,baseline_error=0;
        for(size_t i=0;i<result_new.size();++i){require(isfinite(result_new[i])&&isfinite(result_old[i]),"nonfinite HE output");error=max(error,abs(result_new[i]-activated.values[i]));diff=max(diff,abs(result_new[i]-result_old[i]));baseline_error=max(baseline_error,abs(result_old[i]-activated.values[i]));}
        cout<<"sample="<<repeat<<" warmup="<<(repeat==0)<<" new_seconds="<<new_time<<" baseline_seconds="<<old_time<<" new_oracle_error="<<error<<" baseline_oracle_error="<<baseline_error<<" difference="<<diff<<" output_level="<<last.level()<<'\n';
        require(error<1e-3&&baseline_error<1e-3&&diff<1e-3,"fused operator exceeds original component error budget");
        if(repeat){new_sum+=new_time;old_sum+=old_time;max_error=max(max_error,error);max_baseline_difference=max(max_baseline_difference,diff);}
    }
    if(chain) {
        auto first_expected=activated;auto second_expected=oracle(first_expected);for(auto&v:second_expected.values)v=fit.evaluate(v);
        auto coeff=operation.evaluate(last,keys);auto output=tail.evaluate(coeff,relin,keys);auto actual=layout.unpack(decode(output),co);
        double error=0;for(size_t i=0;i<actual.size();++i)error=max(error,abs(actual[i]-second_expected.values[i]));
        cout<<"chain_error="<<error<<" output_level="<<output.level()<<'\n';require(error<1e-3,"dirty-padding chained fusion failed");
    }
    cout<<"PASS logN="<<logn<<" model_image="<<image<<" tensor="<<h<<'x'<<h<<'x'<<ci<<"->"<<co<<" new_mean_seconds="<<new_sum/iterations<<" baseline_mean_seconds="<<old_sum/iterations<<" max_oracle_error="<<max_error<<" max_baseline_difference="<<max_baseline_difference<<'\n';
    return 0;
}catch(const exception&e){cerr<<"FAIL: "<<e.what()<<'\n';return 1;}
