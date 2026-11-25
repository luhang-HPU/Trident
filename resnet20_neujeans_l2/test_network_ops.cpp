#include "network_ops.h"
#include "parallel_keys.h"
#include "poseidon/factory/poseidon_factory.h"
#include "poseidon/decryptor.h"
#include <iostream>
#include <set>
#include <cmath>
using namespace std;using namespace poseidon;using namespace trident;using namespace trident::neujeans;
void inverse(vector<complex<double>>&x) {
    for(size_t m=x.size();m>=2;m/=2){unsigned p=1;for(size_t j=0;j<m/2;++j){auto r=polar(1.0,2*acos(-1.0)*p/(4*m));
        for(size_t a=0;a<x.size();a+=m){auto u=x[a+j],v=x[a+j+m/2];x[a+j]=(u+v)*.5;x[a+j+m/2]=(u-v)*.5/r;}p=(p*5)&(4*m-1);}}
}
int main()try {
    cout<<unitbuf;PoseidonFactory::get_instance()->set_device_type(DEVICE_SOFTWARE);
    ParametersLiteral p(CKKS,10,9,38,0,0,0,{}, {},sec_level_type::none);
    p.set_log_modulus(TwoLevelPlan::q_bits(),TwoLevelPlan::p_bits());
    auto context=PoseidonFactory::get_instance()->create_poseidon_context(p);CKKSEncoder encoder(context);
    KeyGenerator gen(context,sample_main_ternary_key(context));PublicKey pk;gen.create_public_key(pk);
    Encryptor encryptor(context,pk);Decryptor decryptor(context,gen.secret_key());
    Layout layout(10,2);const unsigned channels=4;const double phase=.47295,scale=exp2(38);
    vector<double>w(10*channels),bias(10);for(size_t i=0;i<w.size();++i)w[i]=.01*sin(i+1);for(unsigned i=0;i<10;++i)bias[i]=.01*i;
    CinSHead head(context,encoder,layout,channels,w,bias,2);
    ConvSpec convolution{channels,channels,vector<double>(9*channels*channels),vector<double>(channels)};
    for(unsigned c=0;c<channels;++c)convolution.weights[(c*channels+c)*9+4]=.5;
    ConvS2C shared(context,encoder,layout,convolution,phase,1,2,0,true);
    set<int> steps;
    auto hr=head.rotations();steps.insert(hr.begin(),hr.end());GaloisKeys keys;
    auto sr=shared.rotations();steps.insert(sr.begin(),sr.end());
    resnet20_parallel_galois_keys(context,gen.secret_key(),vector<int>(steps.begin(),steps.end()),2,keys);
    auto encrypt=[&](const vector<complex<double>>&v){Plaintext pt;encoder.encode(v,context.crt_context()->parms_id_map().at(2),scale,pt);Ciphertext c;encryptor.encrypt(pt,c);return c;};
    auto decode=[&](const Ciphertext&c,bool coeff){Plaintext pt;decryptor.decrypt(c,pt);if(coeff)pt.scale()*=.5;vector<complex<double>>v;encoder.decode(pt,v);if(coeff){for(auto&a:v)a*=.5;inverse(v);const double gain=double(context.parameters_literal()->q()[0].value())/scale*phase;for(auto&a:v)a/=gain;}return v;};
    vector<double> values(channels*4);for(size_t i=0;i<values.size();++i)values[i]=.02*sin(i+1);
    auto packed=layout.pack(values,channels);auto mask=layout.mask(channels);for(size_t i=0;i<packed.size();++i)if(!mask[i])packed[i]=.00152080744;
    auto encrypted=encrypt(packed);vector<double> recovered;double error=0;
    Ciphertext shared_skip;auto shared_main=shared.evaluate(encrypted,keys,&shared_skip);
    recovered=layout.unpack(decode(shared_skip,true),channels);error=0;
    auto main_values=layout.unpack(decode(shared_main,true),channels);double main_error=0;
    for(size_t i=0;i<values.size();++i){error=max(error,abs(values[i]-recovered[i]));main_error=max(main_error,abs(.5*values[i]-main_values[i]));}
    cout<<"shared_skip_error="<<error<<" shared_main_error="<<main_error<<'\n';
    if(error>1e-3||main_error>1e-3)throw runtime_error("shared residual partial DFT mismatch");
    ConvS2C bridge(context,encoder,layout,convolution,phase,1,2,1,true);
    auto br=bridge.rotations();steps.insert(br.begin(),br.end());
    resnet20_parallel_galois_keys(context,gen.secret_key(),vector<int>(steps.begin(),steps.end()),2,keys);
    vector<complex<double>> old(encoder.slot_count(),complex<double>(.07));
    for(unsigned c=0;c<channels;++c)for(unsigned y=0;y<2;++y)for(unsigned x=0;x<2;++x)
        old[legacy_slot(1,2,c,y,x)]=values[(c*2+y)*2+x];
    auto bridge_main=bridge.evaluate(encrypt(old),keys,&shared_skip);
    main_values=layout.unpack(decode(bridge_main,true),channels);
    recovered=layout.unpack(decode(shared_skip,true),channels);error=0;
    for(size_t i=0;i<values.size();++i){error=max(error,abs(values[i]-recovered[i]));error=max(error,abs(.5*values[i]-main_values[i]));}
    cout<<"merged_layout_prefix_error="<<error<<'\n';if(error>1e-3)throw runtime_error("two-level merged bridge mismatch");
    auto output=head.evaluate(encrypted,keys);auto logits=decode(output,false);error=0;
    for(unsigned o=0;o<10;++o){double target=bias[o];for(unsigned c=0;c<channels;++c){double avg=0;for(unsigned q=0;q<4;++q)avg+=values[c*4+q]*10;target+=w[o*channels+c]*avg;}error=max(error,abs(logits[o*layout.slice].real()-target));}
    cout<<"head_error="<<error<<" output_level="<<output.level()<<'\n';if(error>1e-3||output.level()!=1)throw runtime_error("head mismatch");
    cout<<"PASS network_ops\n";return 0;
}catch(const exception&e){cerr<<"FAIL: "<<e.what()<<'\n';return 1;}
