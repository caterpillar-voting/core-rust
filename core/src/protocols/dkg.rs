// Implementation of the FROST DKG: https://eprint.iacr.org/2020/852.pdf. Use Figure 1 on page 12 to follow the protocol. We run the protocol l times in parallel, to get l public keys for multi-recipient ElGamal.
// We pick indexes as follows: i for trustees, r for width of the multi-ElGamal, k for threshold
// WARNING: the "value" at which we evaluate the polynomials is i+1, where i is the trustee number. Evaluation at 0 is reserved for the global public key.

use crate::foundation::group::Group;
use crate::foundation::math::polynomial_evaluation;
use crate::primitives::encryption::{Context, PublicKey, SecretKey};
use crate::primitives::zkp::discrete_log::ZKPDiscreteLog;
use crate::protocols::{BroadcastMessage, Message, SecretState};
use rand_core::{CryptoRng, RngCore};
use std::marker::PhantomData;
use zeroize::{Zeroize, ZeroizeOnDrop};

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

impl<G: Group> DKGProtocol<G> {
    pub fn new(trustees_count: usize, trustee_threshold: usize, length: usize, ctx: &[u8], trustee_index: usize) -> Self {
        let ctx = ctx.to_vec();
        assert!(trustee_threshold < trustees_count, "threshold must be smaller than the number of trustees");
        assert!(trustee_index < trustees_count, "trustee index must be smaller than the number of trustees");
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
    pub fn step_2(&self, state1: &SecretState<DKGStateStep1<G>>, messages1: &Vec<BroadcastMessage<DKGMessageStep1<G>>>) -> Result<Vec<Message<DKGMessageStep2<G>>>, &'static str> {
        let l = self.pub_data.l;
        let t = self.pub_data.t;
        let n = self.pub_data.n;
        let zkp: ZKPDiscreteLog<G> = ZKPDiscreteLog::default();

        // Figure 1, round 1, step 5: check ZKPs of other trustees
        assert_eq!(messages1.len(), n, "messages1 must have n entries");
        let mut successful = true;
        for i in 0..n {
            if i == self.trustee_index {
                continue;
            }

            let mut ctx_i = self.pub_data.ctx.clone();
            ctx_i.append(&mut i.to_le_bytes().to_vec());

            let message1 = &messages1[i];
            assert_eq!(message1.sender, i, "messages1 must be ordered by sender");
            let payload = &message1.payload;
            assert_eq!(payload.phi_lt.len(), l, "phi_lt must have l entries");
            assert_eq!(payload.zkp_l.len(), l, "zkps must have l entries");

            for r in 0..l {
                let mut ctx_ir = ctx_i.clone();
                ctx_ir.append(&mut r.to_le_bytes().to_vec());
                assert_eq!(payload.phi_lt[r].len(), t, "phi_lt[r] must have t entries");
                successful = successful && zkp.verify(&payload.phi_lt[r][0], &payload.zkp_l[r].0, &payload.zkp_l[r].1, &ctx_ir);
            }
        }

        if !successful {
            return Err("invalid data from trustee(s)");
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
                    f_l: (0..l).map(|r| polynomial_evaluation::<G>(&*state1.0.a_lt[r], &i_plus_one)).collect::<Vec<_>>(),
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
    ) -> Result<DKGResult<G>, &'static str> {
        let l = self.pub_data.l;
        let t = self.pub_data.t;
        let n = self.pub_data.n;

        // Figure 1, round 2, step 2: verify shares of other trustees
        assert_eq!(messages1.len(), n, "messages1 must have n entries");
        assert_eq!(messages2.len(), n - 1, "messages2 must have n-1 entries");
        let mut successful = true;
        for i in 0..n {
            if i == self.trustee_index {
                continue;
            }

            let message1 = &messages1[i];
            assert_eq!(message1.sender, i, "messages1 must be ordered by sender");
            assert_eq!(message1.payload.phi_lt.len(), l, "phi_lt must have l entries");
            assert_eq!(message1.payload.zkp_l.len(), l, "zkps must have l entries");

            let i_index = if i > self.trustee_index { i - 1 } else { i };
            let message2 = &messages2[i_index];
            assert_eq!(message2.sender, i, "messages2 must be ordered by sender");
            assert_eq!(message2.payload.f_l.len(), l, "f_l must have l entries");
            assert_eq!(message2.receiver[0], self.trustee_index, "messages2 must be addressed to this trustee");

            for r in 0..l {
                let left = G::basepoint() * &message2.payload.f_l[r]; // g to the r-th polynomial of trustee i evaluated at my point (trustee+1).
                let mut right = G::identity();

                let i_plus_one = G::Scalar::from((self.trustee_index + 1) as u64);
                let mut i_pow_k = G::Scalar::from(1u64);

                let phi_lt_i = &message1.payload.phi_lt[r];
                assert_eq!(phi_lt_i.len(), t, "phi_lt[r] must have t entries");
                for k in 0..t {
                    right = right + &(phi_lt_i[k] * &i_pow_k);
                    i_pow_k = i_pow_k * &i_plus_one;
                }
                successful = successful && (left == right);
            }
        }

        if !successful {
            return Err("invalid data from trustees");
        }

        // Figure 1, round 2, step 3: calculate the secret key
        let sk = (0..l)
            .map(|r| {
                let mut sk_r = G::Scalar::from(0u64);
                for i in 0..n {
                    if i == self.trustee_index {
                        sk_r = sk_r + &polynomial_evaluation::<G>(&*state1.0.a_lt[r], &G::Scalar::from((i + 1) as u64));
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
    use crate::foundation::math::lagrange_coefficients;
    use crate::protocols::_test_utils::{assert_panics_with, extend, mutate_inner, none, shorten, split_by_receiver};
    use crate::protocols::dkg::{DKGMessageStep1, DKGMessageStep2, DKGProtocol, DKGPubData};
    use crate::protocols::{BroadcastMessage, Message};
    use rand::thread_rng;
    use std::marker::PhantomData;

    type G = RistrettoGroup;
    fn construct_protocol(n: usize, t: usize, l: usize) -> Vec<DKGProtocol<G>> {
        let ctx = "test".as_bytes();

        let mut protocols = vec![];
        for i in 0..n {
            let dkg = DKGProtocol {
                pub_data: DKGPubData { l, n, t, ctx: ctx.to_vec() },
                trustee_index: i,
                _marker: PhantomData::<G>,
            };
            protocols.push(dkg);
        }

        protocols
    }

    #[test]
    pub fn run_normal() {
        let (n, t, l) = (3, 2, 2);
        let mut rng = thread_rng();

        let protocols = construct_protocol(n, t, l);

        // step 1
        let (states1, messages1) = (0..n).map(|i| protocols[i].step_1(&mut rng)).unzip::<_, _, Vec<_>, Vec<_>>();

        // step 2
        let messages2 = (0..n).map(|i| protocols[i].step_2(&states1[i], &messages1)).collect::<Vec<_>>();

        // check step 2 successful
        (0..n).for_each(|i| assert!(messages2[i].is_ok()));
        // unwrap and split
        let messages2 = split_by_receiver(&messages2.iter().map(|m| m.as_ref().unwrap().clone()).flatten().collect::<Vec<_>>());

        // step 3
        let result = (0..n).map(|i| protocols[i].step_3(&states1[i], &messages1, &messages2[i])).collect::<Vec<_>>();

        // Check step 3 successful
        (0..n).for_each(|i| assert!(result[i].is_ok()));
        let result = result.iter().map(|r| r.as_ref().unwrap()).collect::<Vec<_>>();

        // Check all global public key are equal
        (1..n).for_each(|i| assert_eq!(result[0].gpk, result[i].gpk));
        // Check the private/public keys are consistent for each trustee
        (0..n).for_each(|i| (0..l).for_each(|r| assert_eq!(G::basepoint() * &result[i].sk.0[r], result[i].pk[r])));

        // Check that the first t secret keys interpolate (at 0) to the secret behind the global public key.
        let abscissae = (0..t).map(|i| <G as Group>::Scalar::from((i + 1) as u64)).collect::<Vec<_>>(); // i holds the evaluation at i+1, so we use abscissae i+1
        let lambdas = lagrange_coefficients::<G>(&abscissae);
        for r in 0..l {
            let recovered = (0..t).fold(<G as Group>::Scalar::from(0), |acc, i| acc + &(result[i].sk.0[r] * &lambdas[i]));
            assert_eq!(G::basepoint() * &recovered, result[0].gpk[r]);
        }
    }
    #[test]
    pub fn invalid_zkp_is_detected_step_2() {
        let (n, t, l) = (3, 2, 2);
        let mut rng = thread_rng();
        let protocols = construct_protocol(n, t, l);
        let (states1, mut messages1) = (0..n).map(|i| protocols[i].step_1(&mut rng)).unzip::<_, _, Vec<_>, Vec<_>>();

        // Wrong own ZKP: irrelevant as not checked
        messages1[0].payload.zkp_l[0].1 = G::scalar_random(&mut rng);
        assert!(protocols[0].step_2(&states1[0], &messages1).is_ok());

        // Change ZKP
        let original = messages1[1].payload.clone();
        messages1[1].payload.zkp_l[0].0 = G::scalar_random(&mut rng);
        assert!(protocols[0].step_2(&states1[0], &messages1).is_err());

        messages1[1].payload = original.clone();
        messages1[1].payload.zkp_l[0].1 = G::scalar_random(&mut rng);
        assert!(protocols[0].step_2(&states1[0], &messages1).is_err());

        // Change the committed constant coefficient
        messages1[1].payload = original.clone();
        messages1[1].payload.phi_lt[0][0] = G::point_random(&mut rng);
        assert!(protocols[0].step_2(&states1[0], &messages1).is_err());

        // context contains sender: a valid payload of trustee 2 is rejected when sent as trustee 1
        messages1[1].payload = original.clone();
        messages1[1].payload = messages1[2].payload.clone();
        assert!(protocols[0].step_2(&states1[0], &messages1).is_err());

        // context considers order: swapping the entries (commitment and ZKP) of r = 0 and r = 1 is detected
        messages1[1].payload = original.clone();
        messages1[1].payload.phi_lt.swap(0, 1);
        messages1[1].payload.zkp_l.swap(0, 1);
        assert!(protocols[0].step_2(&states1[0], &messages1).is_err());
    }

    #[test]
    pub fn invalid_commitment_is_detected_step_3() {
        let (n, t, l) = (3, 2, 2);
        let mut rng = thread_rng();
        let protocols = construct_protocol(n, t, l);

        // step 1
        let (states1, messages1) = (0..n).map(|i| protocols[i].step_1(&mut rng)).unzip::<_, _, Vec<_>, Vec<_>>();

        // step 2
        let messages2 = (0..n).map(|i| protocols[i].step_2(&states1[i], &messages1)).collect::<Vec<_>>();
        let messages2 = &mut messages2.iter().map(|m| m.as_ref().unwrap().clone()).flatten().collect::<Vec<_>>();
        let mut messages2 = messages2.iter().filter(|m| m.receiver.contains(&0)).map(|m| m.clone()).collect::<Vec<_>>();

        // invalid opening is detected
        let original = messages2[1].clone();
        messages2[1].payload.f_l[0] = G::scalar_random(&mut rng);
        assert!(protocols[0].step_3(&states1[0], &messages1, &messages2).is_err());

        // reordered commitment is detected
        messages2[1] = original;
        messages2[1].payload.f_l.swap(0, 1);
        assert!(protocols[0].step_3(&states1[0], &messages1, &messages2).is_err());
    }

    #[test]
    pub fn rejects_malformed_inputs_step_2() {
        let (n, t, l) = (3, 2, 2);
        let protocols = construct_protocol(n, t, l);
        let mut rng = thread_rng();
        let (states1, messages1) = protocols.iter().map(|p| p.step_1(&mut rng)).unzip::<_, _, Vec<_>, Vec<_>>();

        // (label, expected panic message, messages1 modifier)
        // we run as trustee 1, so index 0 of messages1 belongs to another trustee and is actually inspected
        let cases: Vec<(&str, &str, fn(&Vec<BroadcastMessage<DKGMessageStep1<G>>>) -> Vec<BroadcastMessage<DKGMessageStep1<G>>>)> = vec![
            ("messages1 too short", "messages1 must have n entries", shorten),
            ("messages1 too long", "messages1 must have n entries", extend),
            ("messages1 not ordered", "messages1 must be ordered by sender", |m| {
                let mut m = m.clone();
                m.swap(0, 2);
                m
            }),
            ("phi_lt too short", "phi_lt must have l entries", |m| mutate_inner(m, |x| x.payload.phi_lt = shorten(&x.payload.phi_lt))),
            ("phi_lt too long", "phi_lt must have l entries", |m| mutate_inner(m, |x| x.payload.phi_lt = extend(&x.payload.phi_lt))),
            ("zkp_l too short", "zkps must have l entries", |m| mutate_inner(m, |x| x.payload.zkp_l = shorten(&x.payload.zkp_l))),
            ("zkp_l too long", "zkps must have l entries", |m| mutate_inner(m, |x| x.payload.zkp_l = extend(&x.payload.zkp_l))),
            ("phi_lt[0] too short", "phi_lt[r] must have t entries", |m| {
                mutate_inner(m, |x| x.payload.phi_lt[0] = shorten(&x.payload.phi_lt[0]))
            }),
            ("phi_lt[0] too long", "phi_lt[r] must have t entries", |m| {
                mutate_inner(m, |x| x.payload.phi_lt[0] = extend(&x.payload.phi_lt[0]))
            }),
        ];

        for (label, expected, mutate_messages1) in cases {
            assert_panics_with(label, expected, || {
                let _ = protocols[1].step_2(&states1[1], &mutate_messages1(&messages1));
            });
        }
    }

    #[test]
    pub fn rejects_malformed_inputs_step_3() {
        let (n, t, l) = (3, 2, 2);
        let mut rng = thread_rng();
        let protocols = construct_protocol(n, t, l);

        // step 1
        let (states1, messages1) = (0..n).map(|i| protocols[i].step_1(&mut rng)).unzip::<_, _, Vec<_>, Vec<_>>();

        // step 2
        let messages2 = (0..n).map(|i| protocols[i].step_2(&states1[i], &messages1)).collect::<Vec<_>>();
        let messages2 = split_by_receiver(&messages2.iter().map(|m| m.as_ref().unwrap().clone()).flatten().collect::<Vec<_>>());

        // (label, expected panic message, messages1 modifier, messages2 modifier)
        // we run as trustee 1, so index 0 of messages1 / messages2 belongs to another trustee (0) and is actually inspected
        let cases: Vec<(
            &str,
            &str,
            fn(&Vec<BroadcastMessage<DKGMessageStep1<G>>>) -> Vec<BroadcastMessage<DKGMessageStep1<G>>>,
            fn(&Vec<Message<DKGMessageStep2<G>>>) -> Vec<Message<DKGMessageStep2<G>>>,
        )> = vec![
            ("messages1 too short", "messages1 must have n entries", shorten, none),
            ("messages1 too long", "messages1 must have n entries", extend, none),
            ("messages2 too short", "messages2 must have n-1 entries", none, shorten),
            ("messages2 too long", "messages2 must have n-1 entries", none, extend),
            (
                "messages1 not ordered",
                "messages1 must be ordered by sender",
                |m| {
                    let mut m = m.clone();
                    m.swap(0, 2);
                    m
                },
                none,
            ),
            (
                "phi_lt too short",
                "phi_lt must have l entries",
                |m| mutate_inner(m, |x| x.payload.phi_lt = shorten(&x.payload.phi_lt)),
                none,
            ),
            (
                "phi_lt too long",
                "phi_lt must have l entries",
                |m| mutate_inner(m, |x| x.payload.phi_lt = extend(&x.payload.phi_lt)),
                none,
            ),
            (
                "zkp_l too short",
                "zkps must have l entries",
                |m| mutate_inner(m, |x| x.payload.zkp_l = shorten(&x.payload.zkp_l)),
                none,
            ),
            ("zkp_l too long", "zkps must have l entries", |m| mutate_inner(m, |x| x.payload.zkp_l = extend(&x.payload.zkp_l)), none),
            (
                "phi_lt[0] too short",
                "phi_lt[r] must have t entries",
                |m| mutate_inner(m, |x| x.payload.phi_lt[0] = shorten(&x.payload.phi_lt[0])),
                none,
            ),
            (
                "phi_lt[0] too long",
                "phi_lt[r] must have t entries",
                |m| mutate_inner(m, |x| x.payload.phi_lt[0] = extend(&x.payload.phi_lt[0])),
                none,
            ),
            ("f_l too short", "f_l must have l entries", none, |m| mutate_inner(m, |x| x.payload.f_l = shorten(&x.payload.f_l))),
            ("f_l too long", "f_l must have l entries", none, |m| mutate_inner(m, |x| x.payload.f_l = extend(&x.payload.f_l))),
            ("wrong receiver", "messages2 must be addressed to this trustee", none, |m| mutate_inner(m, |x| x.receiver = vec![2])),
        ];

        for (label, expected, mutate_messages1, mutate_messages2) in cases {
            assert_panics_with(label, expected, || {
                let _ = protocols[1].step_3(&states1[1], &mutate_messages1(&messages1), &mutate_messages2(&messages2[1]));
            });
        }
    }
}
