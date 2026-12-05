-- Grounded in qmoosa-zk-groth16-sdk (contracts/core/BaseDappContract.sol, contracts/interfaces/IBaseDapp.sol, test/BaseDappContract.t.sol, tests/reality_check_harness.py)
namespace LeanVerify
def qmoosa_zk_groth16_sdkUnitCostWei : Nat := 100000
def qmoosa_zk_groth16_sdkMaxCap : Nat := 10000
def qmoosa_zk_groth16_sdkDecimals : Nat := 18
inductive QmoosaZkGroth16SdkErr where
  | ok | unauthorized | reentrancyDetected | zeroAddress | underpaid | capExceeded
  deriving Repr, DecidableEq
end LeanVerify
