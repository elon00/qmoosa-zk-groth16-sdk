import LeanVerify.Invariants
namespace LeanVerify
theorem qmoosa_zk_groth16_sdk_reentrancy_blocked (st : ContractState) (amt val : Nat)
    (hLock : st.locked != 1) : qmoosa_zk_groth16_sdkMint st amt val = none := by
  simp [qmoosa_zk_groth16_sdkMint, hLock]

theorem qmoosa_zk_groth16_sdk_underpaid_rejected (st : ContractState) (amt val : Nat)
    (hUnder : val < amt * qmoosa_zk_groth16_sdkUnitCostWei) : qmoosa_zk_groth16_sdkMint st amt val = none := by
  unfold qmoosa_zk_groth16_sdkMint
  simp [Nat.not_le_of_lt hUnder]

theorem qmoosa_zk_groth16_sdk_zero_owner_rejected (st : ContractState) :
    qmoosa_zk_groth16_sdkAcceptOwner st 0 = none := by
  simp [qmoosa_zk_groth16_sdkAcceptOwner]
end LeanVerify
