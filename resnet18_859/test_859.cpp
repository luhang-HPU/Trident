#include "infer_runtime.h"
#include "infer.h"
#include "functional_relu.h"
#include "sparse_encapsulation.h"
#include "poseidon/basics/util/ntt.h"
#include <algorithm>
#include <cmath>
#include <iostream>
#include <iomanip>
#include <numeric>
#include <set>
#include <stdexcept>

using namespace poseidon;
void require(bool value,const char *message) { if (!value) throw std::runtime_error(message); }

int main(int argc,char **argv) try
{
    std::cout << std::unitbuf;
    const int logn=argc>1 ? std::stoi(argv[1]) : 10;
    const bool trace=argc>2 && std::string(argv[2])=="--trace";
    const bool operators_only=argc>2 && std::string(argv[2])=="--operators";
    const bool head_only=argc>2 && std::string(argv[2])=="--head";
    const bool stress_high_input=argc>2 && std::string(argv[2])=="--stress-high-input";
    auto plan=functional_poseidon_plan(kResNet18CompactDnum,31);
    require(plan.logN==kResNet18CompactLogN && plan.logq_chain.size()==20,"wrong production ring/chain");
    const auto p=logp_chain(20,kResNet18CompactDnum);
    require(p==std::vector<std::uint32_t>((20+kResNet18CompactDnum-1)/kResNet18CompactDnum,49),"wrong special primes");
    const auto qsum=std::accumulate(plan.logq_chain.begin(),plan.logq_chain.end(),0u);
    require(qsum==761 && qsum+49*p.size()==kResNet18CompactQPBits,"wrong nominal QP budget");
    const std::vector<std::size_t> expected_layout = kResNet18CompactMaxPages==2
        ? std::vector<std::size_t>{32,8,4,2,1} : std::vector<std::size_t>{64,16,8,4,2};
    require(validate_resnet18_859_layout()==expected_layout,"wrong compact layout");
    if (logn<8 || logn>static_cast<int>(kResNet18CompactLogN)) throw std::invalid_argument("component logN outside profile range");
    plan.logN=logn;plan.log_slots=logn-1;
    auto runtime=make_poseidon_runtime(plan,false);
    const auto key_data=runtime.context.crt_context()->key_context_data();
    std::vector<std::uint64_t> sk(runtime.secret_key.data().data(),runtime.secret_key.data().data()+(1<<logn));
    util::inverse_ntt_negacyclic_harvey(sk.data(),runtime.context.crt_context()->small_ntt_tables()[0]);
    const auto q0=runtime.context.parameters_literal()->q().front().value();
    std::size_t nonzero=0;
    for (auto v:sk) {require(v==0 || v==1 || v==q0-1,"main key is not ternary");nonzero+=v!=0;}
    require(nonzero>sk.size()/2 && nonzero<sk.size()*5/6,"main key is not dense ternary");
    auto config=default_relu_config(plan);
    load_functional_profile(config,"");
    runtime.functional_relu=std::make_shared<ResNet18FunctionalRelu>(runtime.context,plan.functional_plan,*config.functional_fit,
        resnet18_root().parent_path()/"resnet20/functional_params/carrier_k12_d31.txt",2,
        config.functional_profile,runtime.encapsulation);
    auto &activation=*runtime.functional_relu;
    KeyGenerator keys(runtime.context,runtime.secret_key);
    keys.create_relin_keys(runtime.relin_keys);
    if(!head_only) keys.create_galois_keys(activation.rotations(),runtime.galois_keys);
    std::cout << "nominal_QP=" << kResNet18CompactQPBits << " actual_QP=" << key_data->total_coeff_modulus_bit_count()
        << " logN=" << logn << " main_nonzero=" << nonzero
        << " low_sparse_key_bits=" << runtime.encapsulation->low_key_modulus_bits()
        << " sparse_digits=" << runtime.encapsulation->low_key_digit_count()
        << " input_encryption_level=" << (stress_high_input ? 19 : 4)
        << " security=unassessed\n";
    double maximum=0;
    const std::vector<int> sites=(operators_only || head_only) ? std::vector<int>{} : (trace ? std::vector<int>{0} : (logn>=15 ? std::vector<int>{0,13,16} : std::vector<int>{0,1,7,11,13,16}));
    for (int site:sites)
    {
        const auto &selected=config.functional_profile->sites.at(site);
        std::vector<std::vector<double>> values(2,std::vector<double>(runtime.slot_count));
        std::vector<Ciphertext> input(2);
        for (std::size_t pack=0;pack<2;++pack)
        {
            for (std::size_t j=0;j<values[pack].size();++j)
                values[pack][j]= j%4==0 ? 0 : selected.bound*(-.9+1.8*j/(values[pack].size()-1));
            values[pack][1]=-selected.bound;values[pack][2]=selected.bound;
            Plaintext plain;
            if(stress_high_input) runtime.encoder.encode(values[pack],runtime.scale,plain);
            else runtime.encoder.encode(values[pack],runtime.context.crt_context()->parms_id_map().at(4),runtime.scale,plain);
            runtime.encryptor.encrypt(plain,input[pack]);
            runtime.evaluator->drop_modulus(input[pack],input[pack],4);
            for (int level:{4,3})
            {
                const double prime=runtime.context.parameters_literal()->q().at(level).value();
                runtime.evaluator->multiply_const(input[pack],1.0,prime*runtime.scale/input[pack].scale(),input[pack],runtime.encoder);
                runtime.evaluator->rescale(input[pack],input[pack]);
            }
            require(input[pack].level()==2 && std::abs(input[pack].scale()/runtime.scale-1)<1e-10,"conv2 scale planning failed");
        }
        if (trace)
        {
            auto selected_plan=plan.functional_plan; selected_plan.bound=selected.bound;
            trident::PreparedFunctionalBootstrap probe(runtime.context,runtime.encoder,selected_plan,*selected.fit,
                resnet18_root().parent_path()/"resnet20/functional_params/carrier_k12_d31.txt");
            std::vector<std::complex<double>> previous;
            const double pi=std::acos(-1.0);
            auto observe=[&](const std::string &stage,const Ciphertext &ct) {
                if(stage!="cts" && stage!="carrier" && stage!="periodic" && stage!="output")return;
                Plaintext pt;runtime.decryptor.decrypt(ct,pt);
                std::vector<std::complex<double>> actual;runtime.encoder.decode(pt,actual);
                double error=0,rms=0,maximum_input=0;
                for(std::size_t j=0;j<actual.size();++j)
                {
                    std::complex<double> expected;
                    if(stage=="cts")
                    {
                        const double phase=selected.fit->phase*values[0][j]/selected.bound;
                        const auto integer=std::round(12*actual[j].real()-phase);
                        expected=(integer+phase)/12;
                        maximum_input=std::max(maximum_input,std::abs(integer+phase));
                    }
                    else if(stage=="carrier") expected=std::exp(std::complex<double>(0,2*pi*12/8)*previous[j]);
                    else if(stage=="periodic") expected=std::pow(previous[j],8);
                    else
                    {
                        expected=selected.bound*selected.fit->constant;
                        for(unsigned k=1;k<=31;++k)
                            expected+=selected.bound*(std::complex<double>(selected.fit->cosine[k-1],-selected.fit->sine[k-1])*std::pow(previous[j],k)).real();
                    }
                    const double e=std::abs(actual[j]-expected);error=std::max(error,e);rms+=e*e;
                }
                std::cout << std::setprecision(12) << "trace stage=" << stage << " level=" << ct.level()
                    << " logscale=" << std::log2(ct.scale()) << " max_local_error=" << error
                    << " rms_local_error=" << std::sqrt(rms/actual.size()) << " max_modraise_input=" << maximum_input << '\n';
                previous=std::move(actual);
            };
            Ciphertext probe_output;probe.evaluate_with_encoder(input[0],probe_output,*runtime.evaluator,runtime.encoder,
                runtime.relin_keys,runtime.galois_keys,observe,runtime.encapsulation.get());
            return 0;
        }
        double input_error=0;
        {Plaintext p;runtime.decryptor.decrypt(input[0],p);std::vector<std::complex<double>> d;runtime.encoder.decode(p,d);
            for(std::size_t j=0;j<d.size();++j)input_error=std::max(input_error,std::abs(d[j]-values[0][j]));}
        std::cout << "input site=" << selected.name << " max_encryption_and_conv_error=" << input_error << '\n';
        auto output=activation.evaluate_site(selected.name,input,runtime.relin_keys,runtime.galois_keys);
        double error=0;
        for (std::size_t pack=0;pack<2;++pack)
        {
            require(output[pack].level()==4,"bootstrap output is not L4");
            Plaintext plain;runtime.decryptor.decrypt(output[pack],plain);
            std::vector<std::complex<double>> decoded;runtime.encoder.decode(plain,decoded);
            for (std::size_t j=0;j<decoded.size();++j)
                error=std::max(error,std::abs(decoded[j]-selected.fit->evaluate(values[pack][j],selected.bound)));
        }
        std::cout << "site=" << selected.name << " input_level=2 output_level=4 max_error=" << error << '\n';
        require(std::isfinite(error) && error<5e-4,"859-bit fused component error too large");
        maximum=std::max(maximum,error);
    }
    if(!head_only) for (double bound:{1.0,32.0})
    {
        std::vector<double> values(runtime.slot_count);
        for (std::size_t j=0;j<values.size();++j) values[j]=bound*(-.9+1.8*j/(values.size()-1));
        Plaintext plain;
        if(stress_high_input) runtime.encoder.encode(values,runtime.scale,plain);
        else runtime.encoder.encode(values,runtime.context.crt_context()->parms_id_map().at(4),runtime.scale,plain);
        Ciphertext encrypted;runtime.encryptor.encrypt(plain,encrypted);
        runtime.evaluator->drop_modulus(encrypted,encrypted,2);
        auto output=activation.refresh_identity({encrypted},runtime.relin_keys,runtime.galois_keys,bound);
        runtime.decryptor.decrypt(output.front(),plain);
        std::vector<std::complex<double>> decoded;runtime.encoder.decode(plain,decoded);
        double error=0;for(std::size_t j=0;j<values.size();++j) error=std::max(error,std::abs(decoded[j]-values[j]));
        std::cout << "identity bound=" << bound << " output_level=" << output.front().level() << " max_error=" << error << '\n';
        // Dense-secret encryption and rescaling at scale 2^35 have a larger
        // error floor at the production ring. Test normalized identity error
        // here and test the selected head slots and final logits separately.
        require(std::isfinite(error) && error<bound*1e-3,"identity refresh error too large");
    }
    validate_resnet18_859_operators(runtime,stress_high_input);
    std::cout << "PASS maximum_fused_error=" << maximum << '\n';
    return 0;
}
catch (const std::exception &e) {std::cerr << "FAIL: " << e.what() << '\n';return 1;}
