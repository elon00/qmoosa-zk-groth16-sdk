import LeanVerify.Transitions
namespace LeanVerify
def qmoosa_zk_groth16_sdkSupplySafe (st : ContractState) : Prop :=
  st.totalSupply <= qmoosa_zk_groth16_sdkMaxCap ∧ st.senderBalance <= st.totalSupply
end LeanVerify
