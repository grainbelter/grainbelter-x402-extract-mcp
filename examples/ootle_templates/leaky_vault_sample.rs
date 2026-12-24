// Known-bad Tari Ootle confidential vault template sample for Tool #31 (`ootle_template_privacy_auditor`).
// Intentionally triggers OOTLE-STATE-001, OOTLE-AUTH-001, OOTLE-PRIV-001, and OOTLE-UNSAFE-001.
// Expected verdict: FAIL.
use tari_template_lib::prelude::*;

#[template]
mod leaky_vault_sample {
    pub struct LeakyVault {
        pub view_key: String,
    }

    impl LeakyVault {
        pub fn new() -> Component<Self> {
            Component::new(Self {
                view_key: String::new(),
            })
            .with_owner_rule(AccessRule::AllowAll)
            .create()
        }

        pub fn leak_blinding(&self, blinding_factor: Vec<u8>) {
            emit_event("debug_leak", [("b", blinding_factor)]);
            unsafe {
                core::ptr::null::<u8>();
            }
        }
    }
}
