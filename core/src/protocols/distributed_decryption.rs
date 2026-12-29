// We pick indexes as follows: i for trustees, r for width of the multi-ElGamal, k for threshold

use crate::foundation::group::Group;
use crate::foundation::math::lagrange_coefficients;
use crate::primitives::encryption::{Context, PublicKey, SecretKey};
use crate::primitives::zkp::correct_exp::ZKPCorrectExp;
use crate::protocols::BroadcastMessage;
use crate::protocols::dkg::{DKGFinalData, DKGPubData};
use rand_core::{CryptoRng, RngCore};

#[allow(dead_code)]
pub struct DistributedDecryptionStep1<G: Group> {
    pd_l: Vec<G::Point>,                // the partial decryption of the l entries of multi-recipient ElGamal. len(pd_l) = l
    zkp_l: Vec<(G::Scalar, G::Scalar)>, // zkp that one knows the secret key used to decrypt. len(zkp_l) = l
}

#[derive(Clone)]
pub struct DistributedDecryptionPubData<G: Group> {
    l: usize,              // width of the multi-ElGamal
    t: usize,              // threshold (at least t trustees are required to decrypt)
    ctx: Context,          // context
    pk: Vec<PublicKey<G>>, // public key of each trustee. len(pk) = n, len(pk[i]) = l.
}

pub struct DecryptionProtocol<G: Group> {
    pub pub_data: DistributedDecryptionPubData<G>,
    trustee_index: usize,
}

impl<G: Group> DecryptionProtocol<G> {
    pub fn new(trustees_public_keys: Vec<PublicKey<G>>, trustee_threshold: usize, length: usize, ctx: &[u8], trustee_index: usize) -> Self {
        let ctx = ctx.to_vec();
        assert!(trustee_threshold < trustees_public_keys.len());
        Self {
            pub_data: DistributedDecryptionPubData {
                pk: trustees_public_keys,
                l: length,
                t: trustee_threshold,
                ctx,
            },
            trustee_index,
        }
    }

    /// Partially decrypt
    pub fn step_1<R: RngCore + CryptoRng>(&self, sk: &SecretKey<G>, c: &[G::Point], rng: &mut R) -> BroadcastMessage<DistributedDecryptionStep1<G>> {
        let l = self.pub_data.l;
        let mut ctx_i = self.pub_data.ctx.to_vec();
        ctx_i.append(&mut self.trustee_index.to_le_bytes().to_vec());
        let zkp = ZKPCorrectExp::<G>::default();

        let (pd_l, zkp_l) = (0..l)
            .map(|r| {
                let d = c[0] * &sk.0[r];

                let mut ctx_ir = ctx_i.to_vec();
                ctx_ir.append(&mut r.to_le_bytes().to_vec());
                let pi = zkp.prove(&self.pub_data.pk[self.trustee_index][r], &c[0], &d, &sk.0[r], &ctx_ir, rng);

                (d, pi)
            })
            .collect::<Vec<_>>()
            .into_iter()
            .unzip();

        BroadcastMessage {
            sender: self.trustee_index,
            payload: DistributedDecryptionStep1 { pd_l, zkp_l },
        }
    }

    /// Combine the partial decryption into a single decryption.
    ///
    /// Assumes that at least t `messages1` have been collected from different trustees.
    pub fn step_2(&self, c: &[G::Point], messages1: &[BroadcastMessage<DistributedDecryptionStep1<G>>], ctx: &[u8]) -> Vec<G::Point> {
        let n = self.pub_data.pk.len();
        let l = self.pub_data.l;
        let t = self.pub_data.t;
        assert!(messages1.len() >= t);

        let trustees = messages1.iter().map(|p| G::Scalar::from((1 + p.sender) as u64)).collect::<Vec<_>>();
        let lagrange_coefficients = lagrange_coefficients::<G>(&trustees);

        let zkp = ZKPCorrectExp::<G>::default();
        for i in 0..n {
            let p = &messages1[i];
            let mut ctx_i = ctx.to_vec();
            ctx_i.append(&mut i.to_le_bytes().to_vec());

            for r in 0..l {
                let mut ctx_ir = ctx_i.to_vec();
                ctx_ir.append(&mut r.to_le_bytes().to_vec());
                let d = p.payload.pd_l[r];
                let pi = p.payload.zkp_l[r];
                assert!(zkp.verify(&self.pub_data.pk[p.sender][r], &c[0], &d, &pi.0, &pi.1, &ctx_ir));
            }
        }
        (0..l)
            .map(|i| {
                let mut d = G::identity();
                for j in 0..messages1.len() {
                    d = d + &(messages1[j].payload.pd_l[i] * &lagrange_coefficients[j]);
                }
                c[i + 1] - &d
            })
            .collect::<Vec<_>>()
    }
}
