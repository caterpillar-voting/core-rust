use std::marker::PhantomData;
use crate::foundation::group::Group;
use crate::primitives::encryption::SecretKey;
use crate::primitives::zkp::correct_exp::ZKPCorrectExp;
use crate::protocols::dkg::{DKGFinalData};
use rand_core::{CryptoRng, RngCore};
use crate::foundation::math::lagrange_coefficients;
use crate::protocols::BroadcastMessage;

#[allow(dead_code)]
pub struct DistributedDecryptionStep1<G: Group> {
    part_dec: Vec<G::Point>,
    zkps: Vec<(G::Scalar, G::Scalar)>,
}

#[allow(dead_code)]
pub struct DecryptionProtocol<G: Group> {
    trustee: usize,
    _marker: PhantomData<G>,
}

impl<G: Group> DecryptionProtocol<G> {
    pub fn new(trustee: usize) -> Self {
        DecryptionProtocol { trustee, _marker: Default::default() }
    }

    pub fn partial_decrypt<R: RngCore + CryptoRng>(&self, sk: &SecretKey<G>, pk_data: &DKGFinalData<G>, c: &[G::Point], ctx: &[u8], rng: &mut R) -> BroadcastMessage<DistributedDecryptionStep1<G>> {
        let l = pk_data.l;
        let zkp = ZKPCorrectExp::<G>::default();
        let (part_dec, zkps) = (0..l)
            .map(|i| {
                let mut ctxi = ctx.to_vec();
                ctxi.append(&mut self.trustee.to_le_bytes().to_vec());
                ctxi.append(&mut i.to_le_bytes().to_vec());
                let d = c[0] * &sk.0[i];
                let pi = zkp.prove(&pk_data.pk[self.trustee][i], &c[0], &d, &sk.0[i], &ctx, rng);
                (d, pi)
            })
            .collect::<Vec<_>>()
            .into_iter()
            .unzip();

        BroadcastMessage {
            sender: self.trustee,
            payload: DistributedDecryptionStep1 { part_dec, zkps }
        }
    }

    pub fn collect_partial_dec(&self, pk_data: &DKGFinalData<G>, c: &[G::Point], partial_dec: &[BroadcastMessage<DistributedDecryptionStep1<G>>], ctx: &[u8]) -> Vec<G::Point> {
        let n = pk_data.n;
        let l = pk_data.l;
        let t = pk_data.t;
        assert!(partial_dec.len() >= t);
        let zkp = ZKPCorrectExp::<G>::default();
        let trustees = partial_dec.iter().map(|p| G::Scalar::from((1 + p.sender) as u64)).collect::<Vec<_>>();
        let lagrange_coefficients = lagrange_coefficients::<G>(&trustees);
        for k in 0..n {
            let p = &partial_dec[k];
            for i in 0..l {
                let mut ctxi = ctx.to_vec();
                ctxi.append(&mut k.to_le_bytes().to_vec());
                ctxi.append(&mut i.to_le_bytes().to_vec());
                let d = p.payload.part_dec[i];
                let pi = p.payload.zkps[i];
                assert!(zkp.verify(&pk_data.pk[p.sender][i], &c[0], &d, &pi.0, &pi.1, &ctx));
            }
        }
        (0..l)
            .map(|i| {
                let mut d = G::identity();
                for j in 0..partial_dec.len() {
                    d = d + &(partial_dec[j].payload.part_dec[i] * &lagrange_coefficients[j]);
                }
                c[i + 1] - &d
            })
            .collect::<Vec<_>>()
    }
}



