#include "legacy_s2c.h"
#include "parallel_keys.h"
#include <cmath>
#include <iostream>
#include <set>
using namespace std;using namespace poseidon;using namespace trident;using namespace trident::neujeans;
static void inverse(vector<complex<double>>&x) {
    for(size_t m=x.size();m>=2;m/=2){unsigned p=1;for(size_t j=0;j<m/2;++j){auto r=polar(1.0,2*acos(-1.0)*p/(4*m));
        for(size_t a=0;a<x.size();a+=m){auto u=x[a+j],v=x[a+j+m/2];x[a+j]=(u+v)*.5;x[a+j+m/2]=(u-v)*.5/r;}p=(p*5)&(4*m-1);}}
}
int main()try {
    cout<<unitbuf;auto runtime=make_two_level_runtime(10);const auto&params=*runtime.context.parameters_literal();
    const auto assets=filesystem::path(__FILE__).parent_path()/"../resnet20/functional_params";
    const auto fit=FrozenRelu::load(assets/"relu_d31.txt");const double scale=exp2(38);
    LegacyS2C s2c(runtime.context,runtime.encoder,fit.phase,2);
    auto encapsulation=make_shared<SparseEncapsulation>(runtime.context,runtime.secret_key);
    BootstrapTail tail(runtime.context,runtime.encoder,TwoLevelPlan{},fit,assets/"carrier_k12_d31.txt",encapsulation,Layout(10,2),4,2,false);
    auto rotations=s2c.rotations();auto more=tail.rotations();rotations.insert(rotations.end(),more.begin(),more.end());
    sort(rotations.begin(),rotations.end());rotations.erase(unique(rotations.begin(),rotations.end()),rotations.end());
    resnet20_parallel_galois_keys(runtime.context,runtime.secret_key,rotations,2,runtime.galois_keys);
    vector<double> expected(runtime.encoder.slot_count());for(size_t i=0;i<expected.size();++i)expected[i]=.06*sin(.71*i+.2);
    expected.front()=.2;expected.back()=-.18;
    Plaintext plain;runtime.encoder.encode(expected,runtime.context.crt_context()->parms_id_map().at(2),scale,plain);
    Ciphertext current;runtime.encryptor.encrypt(plain,current);
    for(unsigned repeat=0;repeat<2;++repeat) {
        vector<double> gain(expected.size(),.8);Plaintext multiplier;
        runtime.encoder.encode(gain,current.parms_id(),double(params.q()[2].value()),multiplier);
        Ciphertext convolution;runtime.evaluator->multiply_plain(current,multiplier,convolution);
        runtime.evaluator->rescale_dynamic(convolution,convolution,scale);
        if(convolution.level()!=1)throw runtime_error("one-level convolution did not reach L1");
        for(auto&v:expected)v*=.8;
        const auto coefficient=s2c.evaluate(convolution,runtime.galois_keys);
        Plaintext diagnostic;runtime.decryptor.decrypt(coefficient,diagnostic);diagnostic.scale()*=.5;
        vector<complex<double>> signed_values;runtime.encoder.decode(diagnostic,signed_values);for(auto&v:signed_values)v*=.5;
        inverse(signed_values);double linear_error=0;
        const double stc_gain=double(params.q()[0].value())/scale*fit.phase;
        for(size_t i=0;i<expected.size();++i)linear_error=max(linear_error,abs(signed_values[i]/stc_gain-complex<double>(expected[i],0)));
        current=tail.evaluate(coefficient,runtime.relin_keys,runtime.galois_keys);
        runtime.decryptor.decrypt(current,plain);vector<complex<double>> actual;runtime.encoder.decode(plain,actual);
        double activation_error=0;
        for(size_t i=0;i<expected.size();++i){expected[i]=fit.evaluate(expected[i]);activation_error=max(activation_error,abs(actual[i].real()-expected[i]));}
        cout<<"repeat="<<repeat<<" signed_s2c_error="<<linear_error<<" activation_error="<<activation_error<<" output_level="<<current.level()<<'\n';
        if(linear_error>1e-3||activation_error>1e-3||coefficient.level()!=0||current.level()!=2)
            throw runtime_error("two-level legacy interval mismatch");
    }
    cout<<"PASS legacy_two_level application_rescales=2 q_count="<<params.q().size()<<'\n';return 0;
}catch(const exception&e){cerr<<"FAIL: "<<e.what()<<'\n';return 1;}
