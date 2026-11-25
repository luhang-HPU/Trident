#include "network_ops.h"
#include "parallel_keys.h"
#include "poseidon/decryptor.h"
#include "poseidon/factory/poseidon_factory.h"
#include <cmath>
#include <iostream>
#include <set>
using namespace std;
using namespace poseidon;
using namespace trident;
using namespace trident::neujeans;

static void inverse(vector<complex<double>>&x) {
    for(size_t m=x.size();m>=2;m/=2) {
        unsigned p=1;
        for(size_t j=0;j<m/2;++j) {
            auto r=polar(1.0,2*acos(-1.0)*p/(4*m));
            for(size_t a=0;a<x.size();a+=m) {
                auto u=x[a+j],v=x[a+j+m/2];x[a+j]=(u+v)*.5;x[a+j+m/2]=(u-v)*.5/r;
            }
            p=(p*5)&(4*m-1);
        }
    }
}
int main() try {
    cout<<unitbuf;
    PoseidonFactory::get_instance()->set_device_type(DEVICE_SOFTWARE);
    ParametersLiteral p(CKKS,10,9,38,0,0,0,{}, {},sec_level_type::none);
    p.set_log_modulus(resnet20_dnum4::q_bits(),resnet20_dnum4::p_bits());
    auto context=PoseidonFactory::get_instance()->create_poseidon_context(p);CKKSEncoder encoder(context);
    KeyGenerator gen(context,sample_main_ternary_key(context));PublicKey pk;gen.create_public_key(pk);
    RelinKeys relin;gen.create_relin_keys(relin);Encryptor encryptor(context,pk);Decryptor decryptor(context,gen.secret_key());
    auto evaluator=PoseidonFactory::get_instance()->create_ckks_evaluator(context);
    const auto assets=filesystem::path(__FILE__).parent_path()/"../resnet20/functional_params";
    auto fit=FrozenRelu::load(assets/"relu_d31.txt");
    Layout layout(10,2);const unsigned ci=2,co=4,h=2,k=2;const double scale=exp2(38);
    ConvSpec kernel{ci,co,vector<double>(9*ci*co),vector<double>(co)};
    for(size_t i=0;i<kernel.weights.size();++i)kernel.weights[i]=.04*sin(.43*i+1);
    for(unsigned o=0;o<co;++o)kernel.bias[o]=.003*(int(o)-2);
    vector<double> input(ci*4*h*h);
    for(size_t i=0;i<input.size();++i)input[i]=.08*sin(.71*i+.2);
    input.front()=.2;input.back()=-.18;
    ConvS2C even(context,encoder,layout,downsample_kernel(kernel,0),fit.phase,1,2,0,true,
        downsample_repacking(layout,k,ci,0),downsample_residual_sources(layout,ci));
    ConvS2C odd(context,encoder,layout,downsample_kernel(kernel,1),fit.phase,1,2,0,false,
        downsample_repacking(layout,k,ci,1));
    auto encapsulation=make_shared<SparseEncapsulation>(context,gen.secret_key());
    BootstrapTail tail(context,encoder,FunctionalBootstrapPlan{},fit,assets/"carrier_k12_d31.txt",encapsulation,layout,co,2);
    set<int> rotations;
    for(auto*op:{&even,&odd}){auto r=op->rotations();rotations.insert(r.begin(),r.end());}
    auto r=tail.rotations();rotations.insert(r.begin(),r.end());GaloisKeys keys;
    resnet20_parallel_galois_keys(context,gen.secret_key(),vector<int>(rotations.begin(),rotations.end()),2,keys);
    vector<complex<double>> slots(encoder.slot_count());
    // Dirty inactive slots exercise actual extraction instead of relying on
    // zero input outside the valid tensor or equal parity samples.
    fill(slots.begin(),slots.end(),complex<double>(.07));
    for(unsigned c=0;c<ci;++c)for(unsigned y=0;y<2*h;++y)for(unsigned x=0;x<2*h;++x)
        slots[legacy_slot(k,2*h,c,y,x)]=input[(c*2*h+y)*2*h+x];
    Plaintext pt;encoder.encode(slots,context.crt_context()->parms_id_map().at(3),scale,pt);
    Ciphertext encrypted;encryptor.encrypt(pt,encrypted);
    Ciphertext skip;auto coefficient=even.evaluate(encrypted,keys,&skip),other=odd.evaluate(encrypted,keys);
    evaluator->add(coefficient,other,coefficient);
    auto decode=[&](const Ciphertext&c,bool coefficient) {
        Plaintext p;decryptor.decrypt(c,p);if(coefficient)p.scale()*=.5;
        vector<complex<double>>v;encoder.decode(p,v);
        if(coefficient){for(auto&a:v)a*=.5;inverse(v);for(auto&a:v)a/=double(context.parameters_literal()->q()[0].value())/scale*fit.phase;}
        return v;
    };
    vector<double> target(co*h*h),skip_target(co*h*h);
    for(unsigned o=0;o<co;++o)for(unsigned y=0;y<h;++y)for(unsigned x=0;x<h;++x) {
        double sum=kernel.bias[o];
        for(unsigned c=0;c<ci;++c)for(int dy=-1;dy<=1;++dy)for(int dx=-1;dx<=1;++dx) {
            const int yy=2*y+dy,xx=2*x+dx;
            if(yy>=0&&yy<int(2*h)&&xx>=0&&xx<int(2*h))sum+=
                kernel.weights[9*(o*ci+c)+(dy+1)*3+dx+1]*input[(c*2*h+yy)*2*h+xx];
        }
        target[(o*h+y)*h+x]=sum;
    }
    for(unsigned c=0;c<ci;++c)for(unsigned y=0;y<h;++y)for(unsigned x=0;x<h;++x)
        skip_target[((c+ci/2)*h+y)*h+x]=input[(c*2*h+2*y)*2*h+2*x];
    auto linear=layout.unpack(decode(coefficient,true),co),residual=layout.unpack(decode(skip,true),co);
    auto activated=layout.unpack(decode(tail.evaluate(coefficient,relin,keys),false),co);
    double linear_error=0,residual_error=0,activation_error=0;
    for(size_t i=0;i<target.size();++i) {
        linear_error=max(linear_error,abs(linear[i]-target[i]));
        residual_error=max(residual_error,abs(residual[i]-skip_target[i]));
        activation_error=max(activation_error,abs(activated[i]-fit.evaluate(target[i])));
    }
    cout<<"stride2_linear_error="<<linear_error<<" shared_residual_error="<<residual_error
        <<" activation_error="<<activation_error<<'\n';
    if(linear_error>1e-3||residual_error>1e-3||activation_error>1e-3)
        throw runtime_error("stride-two parity fusion mismatch");
    cout<<"PASS stride_two shared_residual=1 bootstrap_calls=1\n";return 0;
}catch(const exception&e){cerr<<"FAIL: "<<e.what()<<'\n';return 1;}
