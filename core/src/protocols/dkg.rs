// Implementation of the FROST DKG: https://eprint.iacr.org/2020/852.pdf. Use Figure 1 on page 12 to follow the protocol. We run the protocol l times in parallel, to get l public keys for multi-recipient ElGamal.
// We pick indexes as follows: i for trustees, r for width of the multi-ElGamal, k for threshold
// WARNING: the "value" at which we evaluate the polynomials is i+1, where i is the trustee number. Evaluation at 0 is reserved for the global public key.

use crate::foundation::group::Group;
use crate::primitives::encryption::{Context, PublicKey, SecretKey};
use crate::primitives::zkp::discrete_log::ZKPDiscreteLog;
use crate::protocols::{BroadcastMessage, Message, SecretState};
use rand_core::{CryptoRng, RngCore};
use std::fmt;
use std::marker::PhantomData;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Errors that can occur while running the DKG.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DKGError {
    /// The data of the listed trustees (by index) failed to verify.
    VerificationFailed(Vec<usize>),
}

impl fmt::Display for DKGError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DKGError::VerificationFailed(trustees) => write!(f, "invalid data from trustee(s): {:?}", trustees),
        }
    }
}

#[derive(Clone)]
pub struct DKGPubData {
    l: usize,     // width of the multi-ElGamal
    n: usize,     // number of trustees
    t: usize,     // threshold (at least t trustees are required to decrypt)
    ctx: Context, // context
}

pub struct DKGProtocol<G: Group> {
    pub pub_data: DKGPubData,
    pub trustee_index: usize,
    _marker: PhantomData<G>,
}

// Data types for step 1
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DKGStateStep1<G: Group> {
    a_lt: Vec<Vec<G::Scalar>>, // the coefficients of the l secret polynomials. len(a_lt) = l, len(a_lt[k]) = t
}
#[derive(Clone)]
pub struct DKGMessageStep1<G: Group> {
    phi_lt: Vec<Vec<G::Point>>,         // commitments to the secret polynomials. len(phi_lt) = l, len(phi_lt[k]) = t
    zkp_l: Vec<(G::Scalar, G::Scalar)>, // zkp that one knows the constant coefficient of the polynomials. len(zkp_l) = l
}
// This type serves for messages for a trustee at the end of step 2, and for messages entering step 3.
// For the outgoing message, the r-th entry of f_l contains the evaluation of the r-th polynomial at the value i+1, where i is the recipient number seen as a G::Scalar. len(f_l) = l.
// For the ingoing message, the r-th entry of f_l contains the evaluation of the r-th polynomial at the value i+1, where i is "self", i.e., the trustee that is currently running step 3.
#[derive(Clone)]
pub struct DKGMessageStep2<G: Group> {
    f_l: Vec<G::Scalar>,
}

// Data types for step 3
pub struct DKGResult<G: Group> {
    pub sk: SecretKey<G>,  // own secret key.
    pub pk: PublicKey<G>,  // own public key.
    pub gpk: PublicKey<G>, // global public key.
}

pub struct DKGFinalData<G: Group> {
    pub l: usize,              // width of the multi-ElGamal
    pub n: usize,              // number of trustees
    pub t: usize,              // threshold (at least t trustees are required to decrypt)
    pub pk: Vec<PublicKey<G>>, // public key of each trustee. len(pk) = n, len(pk[i]) = l.
    pub gpk: PublicKey<G>,     // global public key.
}

// Horner scheme for polynomial evaluation.
fn pol_eval<G: Group>(pol: &[G::Scalar], x: &G::Scalar) -> G::Scalar {
    let t = pol.len();
    let mut res = pol[t - 1].clone();
    for i in (0..(t - 1)).rev() {
        res = res * &x + &pol[i];
    }
    res
}

impl<G: Group> DKGProtocol<G> {
    pub fn new(trustees_count: usize, trustee_threshold: usize, length: usize, ctx: &[u8], trustee_index: usize) -> Self {
        let ctx = ctx.to_vec();
        assert!(trustee_threshold < trustees_count);
        Self {
            pub_data: DKGPubData {
                l: length,
                n: trustees_count,
                t: trustee_threshold,
                ctx,
            },
            trustee_index,
            _marker: Default::default(),
        }
    }

    /// Generate the secret polynomials which will eventually form the secret keys.
    /// Further, commit to them and generate a ZKP for the other trustees.
    pub fn step_1<R: RngCore + CryptoRng>(&self, rng: &mut R) -> (SecretState<DKGStateStep1<G>>, BroadcastMessage<DKGMessageStep1<G>>) {
        let l = self.pub_data.l;
        let t = self.pub_data.t;
        let zkp: ZKPDiscreteLog<G> = ZKPDiscreteLog::default();

        let mut ctx_i = self.pub_data.ctx.clone();
        ctx_i.append(&mut self.trustee_index.to_le_bytes().to_vec());

        // Figure 1, round 1, step 1: sample random values.
        let a_lt = (0..l).map(|_| (0..t).map(|_| G::scalar_random(rng)).collect::<Vec<_>>()).collect::<Vec<_>>();
        // Figure 1, round 1, step 3: compute commitments. step 3 is done first as phi_lt can be reused in step 2
        let phi_lt = (0..l).map(|r| (0..t).map(|k| G::basepoint() * &a_lt[r][k]).collect::<Vec<_>>()).collect::<Vec<_>>();
        // Figure 1, round 1, step 2: ZKP of a_lt[r][0]
        let zkp_l = (0..l)
            .map(|r| {
                let mut ctx_ir = ctx_i.clone();
                ctx_ir.append(&mut r.to_le_bytes().to_vec());
                zkp.prove(&phi_lt[r][0], &a_lt[r][0], &ctx_ir, rng)
            })
            .collect::<Vec<_>>();

        (
            SecretState(DKGStateStep1 { a_lt }),
            BroadcastMessage {
                payload: DKGMessageStep1 { phi_lt, zkp_l },
                sender: self.trustee_index,
            },
        )
    }

    /// Check the ZKPs of the other trustees, and then compute evaluations of our secret polynomials at other trustees' points.
    ///
    /// Assumes `messages1` to be ordered, i.e., `messages1[k].sender == k`.
    /// Assumes each `message1` to be well-formed, i.e., `message1.phi_lt` is of size `l x t` and `message1.zkp_l` is of size `l`.
    pub fn step_2(&self, state1: &SecretState<DKGStateStep1<G>>, messages1: &Vec<BroadcastMessage<DKGMessageStep1<G>>>) -> Result<Vec<Message<DKGMessageStep2<G>>>, DKGError> {
        let l = self.pub_data.l;
        let t = self.pub_data.t;
        let n = self.pub_data.n;
        let zkp: ZKPDiscreteLog<G> = ZKPDiscreteLog::default();

        // Figure 1, round 1, step 5: check ZKPs of other trustees
        assert_eq!(messages1.len(), n);
        let mut failing_trustees: Vec<usize> = vec![];
        for i in 0..n {
            if i == self.trustee_index {
                continue;
            }

            let mut ctx_i = self.pub_data.ctx.clone();
            ctx_i.append(&mut i.to_le_bytes().to_vec());

            let message1 = &messages1[i];
            assert_eq!(message1.sender, i);
            let payload = &message1.payload;
            assert_eq!(payload.phi_lt.len(), l);
            assert_eq!(payload.zkp_l.len(), l);

            let mut successful = true;
            for r in 0..l {
                let mut ctx_ir = ctx_i.clone();
                ctx_ir.append(&mut r.to_le_bytes().to_vec());
                assert_eq!(payload.phi_lt[r].len(), t);
                successful = successful && zkp.verify(&payload.phi_lt[r][0], &payload.zkp_l[r].0, &payload.zkp_l[r].1, &ctx_ir);
            }

            if !successful {
                failing_trustees.push(i);
            }
        }

        if !failing_trustees.is_empty() {
            return Err(DKGError::VerificationFailed(failing_trustees));
        }

        // Figure 1, round 2, step 1: evaluate polynomial for each trustee. Note that the paper indexes the other trustees with l, while we here continue to use i.
        let mut messages: Vec<Message<DKGMessageStep2<G>>> = vec![];
        for i in 0..n {
            if i == self.trustee_index {
                continue;
            }

            let i_plus_one = G::Scalar::from((i + 1) as u64);
            let message = Message {
                payload: DKGMessageStep2 {
                    f_l: (0..l).map(|r| pol_eval::<G>(&*state1.0.a_lt[r], &i_plus_one)).collect::<Vec<_>>(),
                },
                sender: self.trustee_index,
                receiver: vec![i],
            };
            messages.push(message)
        }

        Ok(messages)
    }

    /// Check received data against stuff committed at step 1, and compute own secret and partial public key.
    ///
    /// Assumes `messages1` to be ordered, i.e., `messages1[k].sender == k`.
    /// Assumes each `message1` to be well-formed, i.e., `message1.phi_lt` is of size `l x t` and `message1.zkp_l` is of size `l`.
    ///
    /// Assumes `messages2` to be ordered, i.e., `messages2[k].sender == k`, but without the entry `k == trustee_index`, i.e., `len(messages2) = n-1`.
    /// Assumes each `message2` to be well-formed, i.e., `message2.f_l` is of size `l`.
    pub fn step_3(
        &self,
        state1: &SecretState<DKGStateStep1<G>>,
        messages1: &Vec<BroadcastMessage<DKGMessageStep1<G>>>,
        messages2: &Vec<Message<DKGMessageStep2<G>>>,
    ) -> Result<DKGResult<G>, DKGError> {
        let l = self.pub_data.l;
        let t = self.pub_data.t;
        let n = self.pub_data.n;

        // Figure 1, round 2, step 2: verify shares of other trustees
        assert_eq!(messages1.len(), n);
        assert_eq!(messages2.len(), n - 1);
        let mut failing_trustees: Vec<usize> = vec![];
        for i in 0..n {
            if i == self.trustee_index {
                continue;
            }

            let message1 = &messages1[i];
            assert_eq!(message1.sender, i);
            assert_eq!(message1.payload.phi_lt.len(), l);
            assert_eq!(message1.payload.zkp_l.len(), l);

            let i_index = if i > self.trustee_index { i - 1 } else { i };
            let message2 = &messages2[i_index];
            assert_eq!(message2.sender, i);
            assert_eq!(message2.payload.f_l.len(), l);
            assert_eq!(message2.receiver[0], self.trustee_index);

            let mut successful = true;
            for r in 0..l {
                let left = G::basepoint() * &message2.payload.f_l[r]; // g to the r-th polynomial of trustee i evaluated at my point (trustee+1).
                let mut right = G::identity();

                let i_plus_one = G::Scalar::from((self.trustee_index + 1) as u64);
                let mut i_pow_k = G::Scalar::from(1u64);

                let phi_lt_i = &message1.payload.phi_lt[r];
                assert_eq!(phi_lt_i.len(), t);
                for k in 0..t {
                    right = right + &(phi_lt_i[k] * &i_pow_k);
                    i_pow_k = i_pow_k * &i_plus_one;
                }
                successful = successful && (left == right);
            }

            if !successful {
                failing_trustees.push(i);
            }
        }

        if !failing_trustees.is_empty() {
            return Err(DKGError::VerificationFailed(failing_trustees));
        }

        // Figure 1, round 2, step 3: calculate the secret key
        let sk = (0..l)
            .map(|r| {
                let mut sk_r = G::Scalar::from(0u64);
                for i in 0..n {
                    if i == self.trustee_index {
                        sk_r = sk_r + &pol_eval::<G>(&*state1.0.a_lt[r], &G::Scalar::from((i + 1) as u64));
                    } else {
                        let i_index = if i > self.trustee_index { i - 1 } else { i };
                        let message2 = &messages2[i_index];
                        assert_eq!(message2.sender, i);
                        assert_eq!(message2.receiver[0], self.trustee_index);
                        sk_r = sk_r + &message2.payload.f_l[r];
                    }
                }
                sk_r
            })
            .collect::<Vec<_>>();

        // Figure 1, round 2, step 4, part 1: Public key ("verification share")
        let pk = sk.iter().map(|s| G::basepoint() * &s).collect::<Vec<_>>();

        // Figure 1, round 2, step 4, part 2: Global public key ("group's public key")
        let gpk = (0..l)
            .map(|r| {
                let mut gpk_r = G::identity();
                for i in 0..n {
                    let message1 = &messages1[i];
                    assert_eq!(message1.sender, i);
                    gpk_r = gpk_r + &message1.payload.phi_lt[r][0];
                }
                gpk_r
            })
            .collect::<Vec<_>>();

        Ok(DKGResult { sk: SecretKey(sk), pk, gpk })
    }
}

#[cfg(test)]
mod tests {
    use crate::foundation::group::Group;
    use crate::foundation::group::ristretto::RistrettoGroup;
    use crate::primitives::encryption::el_gamal::ElGamal;
    use crate::protocols::distributed_decryption::{collect_partial_dec, partial_decrypt};
    use crate::protocols::dkg::{DKGFinalData, DKGProtocol, DKGPubData};
    use rand::thread_rng;
    use std::marker::PhantomData;

    type G = RistrettoGroup;

    fn test_dkg_full_run_aux(l: usize) {
        let mut rng = thread_rng();
        let trustee_count = 3usize;
        let trustee_threshold = 2usize;
        let ctx = "test_dkg".as_bytes();

        // Define context for each trustee
        let dkg_pub_data = DKGPubData {
            l,
            n: trustee_count,
            t: trustee_threshold,
            ctx: ctx.to_vec(),
        };
        let mut dkgs = vec![];
        for i in 0..trustee_count {
            let dkg = DKGProtocol {
                pub_data: dkg_pub_data.clone(),
                trustee_index: i,
                _marker: PhantomData::<G>,
            };
            dkgs.push(dkg);
        }

        // All trustees run step 1 and we collect the output (broadcasted).
        let mut states_step1 = vec![];
        let mut messages_step1 = vec![];
        for i in 0..trustee_count {
            let (st1, mes1) = dkgs[i].step_1(&mut rng);
            states_step1.push(st1);
            messages_step1.push(mes1);
        }

        // All trustees run step 2. The output is a list of messages, one for each trustee.
        let mut messages_step2 = vec![];
        for i in 0..trustee_count {
            let mes2 = dkgs[i].step_2(&states_step1[i], &messages_step1);
            messages_step2.append(&mut mes2.unwrap());
        }

        // Collect messages for each trustee.
        let mut collected_messages_step2 = vec![];
        for i in 0..trustee_count {
            let messages_for_trustee = messages_step2.iter().filter(|m| m.receiver.contains(&i)).cloned().collect::<Vec<_>>();
            collected_messages_step2.push(messages_for_trustee);
        }

        // All trustees run step 3
        let mut result = vec![];
        for i in 0..trustee_count {
            let resi = dkgs[i].step_3(&states_step1[i], &messages_step1, &collected_messages_step2[i]);
            result.push(resi.unwrap());
        }
        // Check they agree on the global public key and collect the final data
        for i in 1..trustee_count {
            assert_eq!(result[i].gpk, result[0].gpk);
        }
        let pk_data: DKGFinalData<G> = DKGFinalData {
            l,
            n: trustee_count,
            t: trustee_threshold,
            pk: result.iter().map(|res| res.pk.clone()).collect(),
            gpk: result[0].gpk.clone(),
        };
        let sk: Vec<_> = result.iter().map(|res| res.sk.clone()).collect();

        // Prepare an encrypted message
        let el_gamal = ElGamal::<G>::new(l);
        let r = G::scalar_random(&mut rng);
        let m = (0..l).map(|_| G::point_random(&mut rng)).collect::<Vec<_>>();
        let c = el_gamal.encrypt(&pk_data.gpk, &r, &m);
        // Run partial decryptions
        let mut part_dec = vec![];
        for i in 0..trustee_count {
            let res = partial_decrypt(&sk[i], i, &pk_data, &c, ctx, &mut rng);
            part_dec.push(res);
        }
        // Recombine and check
        let recombined = collect_partial_dec(&pk_data, &c, &part_dec, ctx);
        assert_eq!(recombined, m);
    }

    #[test]
    pub fn test_dkg_full_run() {
        test_dkg_full_run_aux(1);
        test_dkg_full_run_aux(3);
    }
}
