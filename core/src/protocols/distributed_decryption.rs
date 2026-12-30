// We pick indexes as follows: i for trustees, r for width of the multi-ElGamal, k for threshold

use crate::foundation::group::Group;
use crate::foundation::math::lagrange_coefficients;
use crate::primitives::encryption::{Context, PublicKey, SecretKey};
use crate::primitives::zkp::correct_exp::ZKPCorrectExp;
use crate::protocols::BroadcastMessage;
use rand_core::{CryptoRng, RngCore};
use std::marker::PhantomData;

pub struct DistributedDecryptionPubData {
    l: usize,     // width of the multi-ElGamal
    n: usize,     // number of trustees
    t: usize,     // threshold (at least t trustees are required to decrypt)
    ctx: Context, // context
}

pub struct DecryptionProtocol<G: Group> {
    pub pub_data: DistributedDecryptionPubData,
    pub trustee_index: usize,
    _marker: PhantomData<G>,
}

#[derive(Debug, Clone)]
pub struct DistributedDecryptionStep1<G: Group> {
    pd_l: Vec<G::Point>,                // the partial decryption of the l entries of multi-recipient ElGamal. len(pd_l) = l
    zkp_l: Vec<(G::Scalar, G::Scalar)>, // zkp that one knows the secret key used to decrypt. len(zkp_l) = l
}

impl<G: Group> DecryptionProtocol<G> {
    pub fn new(trustees_count: usize, trustee_threshold: usize, length: usize, ctx: &[u8], trustee_index: usize) -> Self {
        let ctx = ctx.to_vec();
        assert!(trustee_threshold < trustees_count);
        assert!(trustee_index < trustees_count);
        Self {
            pub_data: DistributedDecryptionPubData {
                l: length,
                n: trustees_count,
                t: trustee_threshold,
                ctx,
            },
            trustee_index,
            _marker: Default::default(),
        }
    }

    /// Partially decrypt
    ///
    /// Assumes that `c` has `l+1` entries (0 is the randomness).
    /// Assumes the `pk` and `sk` are both of size `l`
    pub fn step_1<R: RngCore + CryptoRng>(&self, c: &[G::Point], pk: &PublicKey<G>, sk: &SecretKey<G>, rng: &mut R) -> BroadcastMessage<DistributedDecryptionStep1<G>> {
        let l = self.pub_data.l;
        assert_eq!(c.len(), l + 1, "ciphertext must have l+1 entries");
        assert_eq!(pk.len(), l, "public key must have l entries");
        assert_eq!(sk.0.len(), l, "secret key must have l entries");

        let mut ctx_i = self.pub_data.ctx.to_vec();
        ctx_i.append(&mut self.trustee_index.to_le_bytes().to_vec());
        let zkp = ZKPCorrectExp::<G>::default();

        let (pd_l, zkp_l) = (0..l)
            .map(|r| {
                let pd = c[0] * &sk.0[r];

                let mut ctx_ir = ctx_i.to_vec();
                ctx_ir.append(&mut r.to_le_bytes().to_vec());
                let pi = zkp.prove(&pk[r], &c[0], &pd, &sk.0[r], &ctx_ir, rng);

                (pd, pi)
            })
            .unzip();

        BroadcastMessage {
            sender: self.trustee_index,
            payload: DistributedDecryptionStep1 { pd_l, zkp_l },
        }
    }

    /// Combine the partial decryption into a single decryption.
    ///
    /// Assumes that `c` has `l+1` entries (0 is the randomness).
    /// Assumes that at least t `messages1` have been collected from different trustees.
    /// Assumes each `message1` to be well-formed, i.e., `message1.pd_l` is of size `l` and `message1.zkp_l` is of size `l`.
    /// Assumes the `pks` are ordered (i.e., at index `i` are the `pks` of trustee `i`) and len(pks[i]) = l
    pub fn step_2(&self, c: &[G::Point], pks: &Vec<PublicKey<G>>, messages1: &[BroadcastMessage<DistributedDecryptionStep1<G>>]) -> Result<Vec<G::Point>, &'static str> {
        let l = self.pub_data.l;
        let n = self.pub_data.n;
        let t = self.pub_data.t;
        assert_eq!(c.len(), l + 1, "ciphertext must have l+1 entries");
        assert_eq!(pks.len(), n, "public keys must have n entries");

        assert!(messages1.len() >= t, "insufficient messages");
        let trustees = messages1.iter().map(|p| G::Scalar::from((1 + p.sender) as u64)).collect::<Vec<_>>();
        let lagrange_coefficients = lagrange_coefficients::<G>(&trustees); // note: will panic if there are duplicates in trustees

        // verify ZKP of trustees
        let zkp = ZKPCorrectExp::<G>::default();
        let mut successful = true;
        for message1 in messages1.iter() {
            if message1.sender == self.trustee_index {
                continue;
            }

            assert_eq!(message1.payload.pd_l.len(), l, "partial decryptions must have l entries");
            assert_eq!(message1.payload.zkp_l.len(), l, "zkps must have l entries");
            assert_eq!(pks[message1.sender].len(), l, "public key of sender must have l entries");

            let mut ctx_i = self.pub_data.ctx.to_vec();
            ctx_i.append(&mut message1.sender.to_le_bytes().to_vec());

            for r in 0..l {
                let pd = message1.payload.pd_l[r];

                let mut ctx_ir = ctx_i.to_vec();
                ctx_ir.append(&mut r.to_le_bytes().to_vec());
                let pi = message1.payload.zkp_l[r];
                successful = successful && zkp.verify(&pks[message1.sender][r], &c[0], &pd, &pi.0, &pi.1, &ctx_ir);
            }
        }

        if !successful {
            return Err("ZKP verification failed");
        }

        let decryption = (0..l)
            .map(|r| {
                let mut d = G::identity();
                for (i, message1) in messages1.iter().enumerate() {
                    d = d + &(message1.payload.pd_l[r] * &lagrange_coefficients[i]);
                }
                c[r + 1] - &d // r+1 because the randomness is at index 0
            })
            .collect::<Vec<_>>();

        Ok(decryption)
    }
}

#[cfg(test)]
mod tests {
    use crate::foundation::group::Group;
    use crate::foundation::group::ristretto::RistrettoGroup;
    use crate::foundation::math::polynomial_evaluation;
    use crate::primitives::encryption::el_gamal::ElGamal;
    use crate::primitives::encryption::{PublicKey, SecretKey};
    use crate::protocols::BroadcastMessage;
    use crate::protocols::distributed_decryption::{DecryptionProtocol, DistributedDecryptionStep1};
    use rand::thread_rng;
    use crate::protocols::_test_utils::{assert_panics_with, extend, longer, none, shorten, shorter};

    type G = RistrettoGroup;
    type S = <G as Group>::Scalar;
    type P = <G as Group>::Point;

    fn emulate_dkg(n: usize, t: usize, l: usize) -> (PublicKey<G>, Vec<PublicKey<G>>, Vec<SecretKey<G>>) {
        let mut rng = thread_rng();

        let polynomials = (0..l).map(|_| (0..t).map(|_| G::scalar_random(&mut rng)).collect::<Vec<_>>()).collect::<Vec<_>>();
        let eval = |r: usize, x: u64| polynomial_evaluation::<G>(&polynomials[r], &S::from(x));
        let sks = (0..n).map(|i| SecretKey((0..l).map(|r| eval(r, (i + 1) as u64)).collect::<Vec<_>>())).collect::<Vec<_>>();
        let pks = (0..n).map(|i| (0..l).map(|r| G::basepoint() * &sks[i].0[r]).collect::<Vec<_>>()).collect::<Vec<_>>();
        let gpk = (0..l).map(|r| G::basepoint() * &polynomials[r][0]).collect::<Vec<_>>();

        (gpk, pks, sks)
    }

    fn emulate_encryption(pk: PublicKey<G>) -> (Vec<P>, Vec<P>) {
        let mut rng = thread_rng();
        let m = (0..pk.len()).map(|_| G::point_random(&mut rng)).collect::<Vec<_>>();

        let el_gamal = ElGamal::<G>::new(pk.len());
        let r = G::scalar_random(&mut rng);
        let c = el_gamal.encrypt(&pk, &r, &m);

        (m, c)
    }

    fn do_step_1(n: usize, t: usize, l: usize, ctx: &[u8], c: &Vec<P>, pks: &Vec<PublicKey<G>>, sks: &Vec<SecretKey<G>>) -> Vec<BroadcastMessage<DistributedDecryptionStep1<G>>> {
        let mut rng = thread_rng();

        let mut part_dec = vec![];
        for i in 0..n {
            let protocol = DecryptionProtocol::<G>::new(n, t, l, ctx, i);
            let res = protocol.step_1(&c, &pks[i], &sks[i], &mut rng);
            part_dec.push(res);
        }

        part_dec
    }

    #[test]
    pub fn run_normal() {
        let (n, t, l, ctx) = (3, 2, 2, "test".as_bytes());
        let (gpk, pks, sks) = emulate_dkg(n, t, l);
        let (m, c) = emulate_encryption(gpk);

        let mut part_dec = do_step_1(n, t, l, ctx, &c, &pks, &sks);

        // Do full decryption
        let protocol = DecryptionProtocol::<G>::new(n, t, l, ctx, 0);
        let recombined = protocol.step_2(&c, &pks, &part_dec);
        assert_eq!(recombined.unwrap(), m);

        // Do decryption with one party less
        part_dec.remove(0);
        let protocol = DecryptionProtocol::<G>::new(n, t, l, ctx, 1);
        let recombined = protocol.step_2(&c, &pks, &part_dec);
        assert_eq!(recombined.unwrap(), m);
    }

    #[test]
    #[should_panic(expected = "insufficient messages")]
    pub fn insufficient_trustees_panic() {
        let (n, t, l, ctx) = (3, 2, 2, "test".as_bytes());
        let (gpk, pks, sks) = emulate_dkg(n, t, l);
        let (_, c) = emulate_encryption(gpk);

        // Do partial decryption
        let mut part_dec = do_step_1(n, t, l, ctx, &c, &pks, &sks);

        // Try decryption with insufficient parties
        part_dec.remove(0);
        part_dec.remove(0);
        let protocol = DecryptionProtocol::<G>::new(n, t, l, ctx, 0);
        protocol.step_2(&c, &pks, &part_dec).unwrap();
    }

    #[test]
    pub fn invalid_zkp_is_detected() {
        let (n, t, l, ctx) = (3, 2, 2, "test".as_bytes());
        let (gpk, pks, sks) = emulate_dkg(n, t, l);
        let (_, c) = emulate_encryption(gpk);

        // Do partial decryption
        let mut part_dec = do_step_1(n, t, l, ctx, &c, &pks, &sks);

        // Fake own ZKP: irrelevant as not checked
        part_dec[0].payload.zkp_l[0].1 = G::scalar_random(&mut thread_rng());
        let protocol = DecryptionProtocol::<G>::new(n, t, l, ctx, 0);
        assert!(protocol.step_2(&c, &pks, &part_dec).is_ok());

        // Fake other ZKP
        part_dec[1].payload.zkp_l[0].1 = G::scalar_random(&mut thread_rng());
        let protocol = DecryptionProtocol::<G>::new(n, t, l, ctx, 0);
        assert!(protocol.step_2(&c, &pks, &part_dec).is_err());
    }

    #[test]
    pub fn rejects_malformed_inputs_step_1() {
        let (n, t, l, ctx) = (3, 2, 2, "test".as_bytes());
        let (gpk, pks, sks) = emulate_dkg(n, t, l);
        let (_, c) = emulate_encryption(gpk);
        let pk = pks[0].clone();
        let sk = sks[0].0.clone();

        // (label, expected panic message, c modifier, pk modifier, sk modifier)
        let cases: Vec<(&str, &str, fn(&Vec<P>) -> Vec<P>, fn(&Vec<P>) -> Vec<P>, fn(&Vec<S>) -> Vec<S>)> = vec![
            ("c too short", "ciphertext must have l+1 entries", shorten, none, none),
            ("c too long", "ciphertext must have l+1 entries", extend, none, none),
            ("pk too short", "public key must have l entries", none, shorten, none),
            ("pk too long", "public key must have l entries", none, extend, none),
            ("sk too short", "secret key must have l entries", none, none, shorten),
            ("sk too long", "secret key must have l entries", none, none, extend),
        ];

        // Check all cases throw
        let protocol = DecryptionProtocol::<G>::new(n, t, l, ctx, 0);
        for (label, expected, mutate_c, mutate_pk, mutate_sk) in cases {
            assert_panics_with(label, expected, || {
                protocol.step_1(&mutate_c(&c), &(mutate_pk(&pk)), &SecretKey(mutate_sk(&sk)), &mut thread_rng());
            });
        }
    }
    #[test]
    pub fn rejects_malformed_inputs_step_2() {
        type M = BroadcastMessage<DistributedDecryptionStep1<G>>;

        let (n, t, l, ctx) = (3, 2, 2, "test".as_bytes());
        let (gpk, pks, sks) = emulate_dkg(n, t, l);
        let (_, c) = emulate_encryption(gpk);
        let messages1 = do_step_1(n, t, l, ctx, &c, &pks, &sks);

        let with_msgs = |mutate: &dyn Fn(&mut Vec<M>)| {
            let mut msgs = messages1.clone();
            mutate(&mut msgs);
            msgs
        };
        let with_pks = |mutate: &dyn Fn(&mut Vec<PublicKey<G>>)| {
            let mut pks = pks.clone();
            mutate(&mut pks);
            pks
        };

        // The protocol runs as trustee 0, so messages of trustee 1 and 2 are verified (own message is skipped).
        // (label, expected panic message, c, pks, messages1)
        let cases: Vec<(&str, &str, Vec<P>, Vec<PublicKey<G>>, Vec<M>)> = vec![
            ("c too short", "ciphertext must have l+1 entries", shorter(&c), pks.clone(), messages1.clone()),
            ("c too long", "ciphertext must have l+1 entries", longer(&c), pks.clone(), messages1.clone()),
            ("pks too short", "public keys must have n entries", c.clone(), shorter(&pks), messages1.clone()),
            ("pks too long", "public keys must have n entries", c.clone(), longer(&pks), messages1.clone()),
            ("pks[1] too short", "public key of sender must have l entries", c.clone(), with_pks(&|p| p[1] = shorter(&p[1])), messages1.clone()),
            ("pks[1] too long", "public key of sender must have l entries", c.clone(), with_pks(&|p| p[1] = longer(&p[1])), messages1.clone()),
            ("too few messages", "insufficient messages", c.clone(), pks.clone(), with_msgs(&|m| m.truncate(t - 1))),
            ("pd_l too short", "partial decryptions must have l entries", c.clone(), pks.clone(), with_msgs(&|m| m[1].payload.pd_l = shorter(&m[1].payload.pd_l))),
            ("pd_l too long", "partial decryptions must have l entries", c.clone(), pks.clone(), with_msgs(&|m| m[1].payload.pd_l = longer(&m[1].payload.pd_l))),
            ("zkp_l too short", "zkps must have l entries", c.clone(), pks.clone(), with_msgs(&|m| m[1].payload.zkp_l = shorter(&m[1].payload.zkp_l))),
            ("zkp_l too long", "zkps must have l entries", c.clone(), pks.clone(), with_msgs(&|m| m[1].payload.zkp_l = longer(&m[1].payload.zkp_l))),
        ];

        // Check all cases throw
        let protocol = DecryptionProtocol::<G>::new(n, t, l, ctx, 0);
        for (label, expected, c, pks, messages1) in cases {
            assert_panics_with(label, expected, || {
                let _ = protocol.step_2(&c, &pks, &messages1);
            });
        }
    }
}
