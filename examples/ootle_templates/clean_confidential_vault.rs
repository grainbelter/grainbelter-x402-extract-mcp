// Known-good Tari Ootle confidential vault template sample for Tool #31 (`ootle_template_privacy_auditor`).
// Expected verdict: PASS (Grade A+, 0 privacy/security findings).
use tari_template_lib::prelude::*;

#[template]
mod clean_confidential_vault {
    pub struct CleanConfidentialVault {
        vault: Vault,
        commitment_digest: [u8; 32],
    }

    impl CleanConfidentialVault {
        pub fn new(commitment_digest: [u8; 32]) -> Component<Self> {
            Component::new(Self {
                vault: Vault::new_empty(XTR),
                commitment_digest,
            })
            .with_owner_rule(OwnerRule::OwnedBySigner)
            .create()
        }

        pub fn withdraw_private(&mut self, proof: ConfidentialWithdrawProof) -> Bucket {
            self.vault.withdraw_confidential(proof)
        }
    }
}
