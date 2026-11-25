#include "network_ops.h"
#include <cmath>
#include <iostream>
using namespace std;
using namespace poseidon;
using namespace trident::neujeans;
static vector<complex<double>> apply_matrix(const RawDiagonals& matrix,const vector<complex<double>>&x) {
    vector<complex<double>> result(x.size());
    for(const auto&[r,d]:matrix)for(size_t row=0;row<x.size();++row)result[row]+=d[row]*x[(row+r)&(x.size()-1)];
    return result;
}
int main() try {
    cout<<unitbuf;Layout layout(15,8);
    HomomorphicDFTMatrixLiteral literal(decode,15,14,2,{1,1},true,1,false,1,{8,6});
    auto dft=literal.gen_matrices();
    vector<complex<double>> input(16384);
    for(size_t i=0;i<input.size();++i)input[i]={.03*sin(.71*i),.02*cos(.37*i)};
    for(unsigned test=0;test<3;++test) {
        auto permutation=test?downsample_repacking(layout,2,32,test-1):repacking_matrix(layout,4,64);
        auto factor=factor_repacking(layout,64,permutation,dft[0]);
        auto reference=apply_matrix(dft[0],apply_matrix(permutation,input));
        auto actual=apply_matrix(factor.second,apply_matrix(factor.first,input));
        double error=0;for(size_t i=0;i<actual.size();++i)error=max(error,abs(actual[i]-reference[i]));
        cout<<"layout="<<test<<" original_diagonals="<<permutation.size()<<" coarse_diagonals="
            <<factor.first.size()<<" combined_local_diagonals="<<factor.second.size()<<" matrix_error="<<error<<'\n';
        if(error>1e-10||factor.first.size()>=permutation.size())throw runtime_error("factored layout matrix mismatch");
    }
    cout<<"PASS actual_N32768_layout_plans\n";return 0;
}catch(const exception&e){cerr<<"FAIL: "<<e.what()<<'\n';return 1;}
