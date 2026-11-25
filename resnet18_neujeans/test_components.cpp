#include "backend.h"
#include "sparse_encapsulation.h"
#include <algorithm>
#include <cmath>
#include <iostream>
#include <set>

using namespace poseidon;
using namespace trident;
using namespace trident::neujeans18;
using namespace std;
void require(bool ok,const char* message){if(!ok)throw runtime_error(message);}
void inverse(vector<complex<double>>&x) {
    for(size_t m=x.size();m>=2;m/=2) {
        unsigned p=1;
        for(size_t j=0;j<m/2;++j) {
            auto root=polar(1.,2*acos(-1.)*p/(4*m));
            for(size_t a=0;a<x.size();a+=m) {
                auto u=x[a+j],v=x[a+j+m/2];x[a+j]=(u+v)*.5;x[a+j+m/2]=(u-v)*.5/root;
            }
            p=(p*5)&(4*m-1);
        }
    }
}
vector<double> convolution(const vector<double>&input,const Layout&l,const ConvSpec&s) {
    vector<double>out(s.output_channels*l.h*l.h);
    for(unsigned o=0;o<s.output_channels;++o)for(unsigned y=0;y<l.h;++y)for(unsigned x=0;x<l.h;++x) {
        auto&v=out[(o*l.h+y)*l.h+x];v=s.bias[o];
        for(unsigned i=0;i<s.input_channels;++i)for(int dy=-1;dy<=1;++dy)for(int dx=-1;dx<=1;++dx) {
            int yy=int(y)+dy,xx=int(x)+dx;if(yy<0||xx<0||yy>=int(l.h)||xx>=int(l.h))continue;
            v+=input[(i*l.h+yy)*l.h+xx]*s.weights[9*(o*s.input_channels+i)+3*(dy+1)+dx+1];
        }
    }
    return out;
}
int main(int argc,char**argv) try {
    cout<<unitbuf;
    const unsigned logn=argc>1?stoul(argv[1]):10,c=3;
    auto plan=functional_poseidon_plan(4,31);plan.logN=logn;plan.log_slots=logn-1;
    auto r=make_poseidon_runtime(plan,false);Layout layout(logn,7);
    auto profile=FunctionalReluProfile::load(resnet18_root()/"functional_profiles/distribution_d31/profile.txt");
    const auto&a=profile->at("layer4.block1.relu1"),&b=profile->at("layer4.block1.output_relu");
    ConvSpec s{c,c,vector<double>(9*c*c),vector<double>(c)};
    for(unsigned i=0;i<s.weights.size();++i)s.weights[i]=.02*sin(.17*i+1);
    for(unsigned i=0;i<c;++i)s.bias[i]=.0004*cos(i+1);
    const double ratio=(b.fit->phase/b.bound)/(a.fit->phase/a.bound);
    ConvS2C first(r.context,r.encoder,layout,s,a.fit->phase,a.bound,2,0,true,
                 legacy_bridge(layout,c,2,1),{},ratio);
    ConvS2C second(r.context,r.encoder,layout,s,b.fit->phase,b.bound,2);
    auto ap=plan.functional_plan;ap.bound=a.bound;auto bp=ap;bp.bound=b.bound;
    auto carrier=resnet18_root().parent_path()/"resnet20/functional_params/carrier_k12_d31.txt";
    BootstrapTail ta(r.context,r.encoder,ap,*a.fit,carrier,r.encapsulation,layout,c,2);
    BootstrapTail tb(r.context,r.encoder,bp,*b.fit,carrier,r.encapsulation,layout,c,2);
    PoolHead head(r.context,r.encoder,layout,c,2);
    set<int>steps{0};auto add=[&](auto& op){auto v=op.rotations();steps.insert(v.begin(),v.end());};
    add(first);add(second);add(ta);add(tb);add(head);
    KeyGenerator keys(r.context,r.secret_key);keys.create_relin_keys(r.relin_keys);
    keys.create_galois_keys(vector<int>(steps.begin(),steps.end()),r.galois_keys);
    auto decode=[&](const Ciphertext&x){Plaintext p;r.decryptor.decrypt(x,p);vector<complex<double>>v;r.encoder.decode(p,v);return v;};
    auto encrypt=[&](const vector<complex<double>>&v,unsigned level){Plaintext p;r.encoder.encode(v,r.context.crt_context()->parms_id_map().at(level),r.scale,p);Ciphertext x;r.encryptor.encrypt(p,x);return x;};
    vector<double> input(c*49);for(unsigned i=0;i<input.size();++i)input[i]=.02*sin(i*.3+1);
    input.front()=.04;input.back()=-.04;
    vector<complex<double>> legacy(r.slot_count,.071); // deliberately dirty unused slots
    for(unsigned ch=0;ch<c;++ch)for(unsigned y=0;y<7;++y)for(unsigned x=0;x<7;++x)
        legacy[(y*2+ch/2)*14+x*2+ch%2]=input[(ch*7+y)*7+x];
    auto expected=convolution(input,layout,s);
    Ciphertext skip;auto q0=first.evaluate(encrypt(legacy,3),r.galois_keys,&skip);
    auto linear=decode(q0);inverse(linear);
    const double gain=double(r.context.parameters_literal()->q()[0].value())/r.scale*a.fit->phase/a.bound;
    double linear_error=0;
    for(unsigned ch=0;ch<c;++ch)for(unsigned y=0;y<7;++y)for(unsigned x=0;x<7;++x)
        linear_error=max(linear_error,abs(linear[layout.slot(ch,y,x)]/gain-expected[(ch*7+y)*7+x]));
    cout<<"linear_oracle_error="<<linear_error<<'\n';
    require(linear_error<1e-3,"three-level convolution/bridge mismatch");
    for(auto&v:expected)v=a.fit->evaluate(v,a.bound);
    auto relu=ta.evaluate(q0,r.relin_keys,r.galois_keys);
    auto actual=layout.unpack(decode(relu),c);double activation_error=0;
    for(unsigned i=0;i<actual.size();++i)activation_error=max(activation_error,abs(actual[i]-expected[i]));
    require(activation_error<1e-3,"per-site first activation mismatch");
    expected=convolution(expected,layout,s);
    for(unsigned i=0;i<expected.size();++i)expected[i]=b.fit->evaluate(expected[i]+input[i],b.bound);
    r.evaluator->drop_modulus(relu,relu,3);q0=second.evaluate(relu,r.galois_keys);r.evaluator->add(q0,skip,q0);
    auto result=tb.evaluate(q0,r.relin_keys,r.galois_keys);actual=layout.unpack(decode(result),c);
    double residual_error=0;for(unsigned i=0;i<actual.size();++i)residual_error=max(residual_error,abs(actual[i]-expected[i]));
    require(residual_error<1e-3,"different-bound shared residual mismatch");
    auto pooled=decode(head.evaluate(result,r.galois_keys));double head_error=0;
    for(unsigned ch=0;ch<c;++ch) {
        double mean=0;for(unsigned i=0;i<49;++i)mean+=expected[ch*49+i]*20/49;
        head_error=max(head_error,abs(pooled[ch].real()-mean));
    }
    require(head_error<1e-2,"CinS GAP/channel compression mismatch");
    auto dirty=layout.pack(input,c);auto mask=layout.mask(c);
    for(unsigned i=0;i<dirty.size();++i)if(!mask[i])dirty[i]=.19;
    pooled=decode(head.evaluate(encrypt(dirty,4),r.galois_keys));double dirty_error=0;
    for(unsigned ch=0;ch<c;++ch) {
        double mean=0;for(unsigned i=0;i<49;++i)mean+=input[ch*49+i]*20/49;
        dirty_error=max(dirty_error,abs(pooled[ch].real()-mean));
    }
    require(dirty_error<1e-4,"dirty padding leaked into pooling");
    cout<<"PASS logN="<<logn<<" Q20=1 p8_h7=1 conv_depth=3 linear_error="<<linear_error
        <<" activation_error="<<activation_error<<" residual_error="<<residual_error
        <<" head_error="<<head_error<<" dirty_padding_error="<<dirty_error<<'\n';
    return 0;
}catch(const exception&e){cerr<<"FAIL "<<e.what()<<'\n';return 1;}
