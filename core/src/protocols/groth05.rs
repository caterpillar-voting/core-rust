/* Verifiable mixnet based on "A Verifiable Secret Shuffle of Homomorphic Encryptions" by Groth.
  See https://eprint.iacr.org/2005/246 .
  Three main functions :
  - shuffle
  - gen_shuffle_proof
  - verify_shuffle_proof
  Internally, it uses a shuffle of known content. This is not exported.

  It works with ElGamal encryption, in the "multi-recipient" setting.
*/

use crate::foundation::group::{ByteNormalize, Group};
use crate::primitives::commitment::pedersen::Pedersen;
use crate::primitives::encryption::PublicKey;
use crate::primitives::encryption::el_gamal::ElGamal;
use rand_core::{CryptoRng, RngCore};
use sha3::Shake128;
use sha3::digest::ExtendableOutput;
use sha3::digest::Update;
use std::io::Read;

// Picking a uniform random permutation, Knuth's algorithm.
fn random_integer<R: RngCore + CryptoRng>(n: usize, rng: &mut R) -> usize {
    let pow2 = n.next_power_of_two();
    loop {
        let x = rng.next_u64() as usize;
        let x = x % pow2;
        if x < n {
            return x;
        }
    }
}
fn random_permutation<R: RngCore + CryptoRng>(n: usize, rng: &mut R) -> Vec<usize> {
    let mut pi = (0..n).collect::<Vec<_>>();
    for i in 0..n {
        let offset = random_integer(n - i, rng);
        pi.swap(i, i + offset);
    }
    pi
}

// FIXME: where does this belong ?
pub type EGCiphertext<G> = Vec<<G as Group>::Point>;

// Returns
// - new ciphertexts
// - the permutation that has been used
// - the randomness that has been used
pub fn shuffle<G: Group, R: RngCore + CryptoRng>(input_ciphertexts: &Vec<EGCiphertext<G>>, pk: &PublicKey<G>, rng: &mut R) -> (Vec<EGCiphertext<G>>, Vec<G::Scalar>, Vec<usize>) {
    let n = input_ciphertexts.len();
    let pi = random_permutation(n, rng);
    let (res, r) = shuffle_with_perm::<G, R>(&input_ciphertexts, &pi, pk, rng);
    (res, r, pi)
}

fn shuffle_with_perm<G: Group, R: RngCore + CryptoRng>(input_ciphertexts: &Vec<EGCiphertext<G>>, pi: &Vec<usize>, pk: &PublicKey<G>, rng: &mut R) -> (Vec<EGCiphertext<G>>, Vec<G::Scalar>) {
    let n = input_ciphertexts.len();
    assert_eq!(n, pi.len());
    let eg = ElGamal::<G>::new(input_ciphertexts[0].len() - 1);
    let mut res = vec![EGCiphertext::<G>::default(); n];
    let mut r = vec![G::Scalar::from(0); n];
    for i in 0..n {
        let j = pi[i];
        r[i] = G::scalar_random(rng);
        res[i] = eg.reencrypt(pk, &r[i], &input_ciphertexts[j]);
    }
    (res, r)
}

// Serialization of data for Fiat-Shamir
fn append_group_elt<G: Group>(buf: &mut Vec<u8>, x: &G::Point) {
    buf.push(b'|');
    buf.append(&mut x.normalize());
}
fn append_ciphertext<G: Group>(buf: &mut Vec<u8>, x: &EGCiphertext<G>) {
    for xi in x.iter() {
        append_group_elt::<G>(buf, xi);
    }
}
fn append_scalar<G: Group>(buf: &mut Vec<u8>, x: &G::Scalar) {
    buf.push(b'|');
    buf.append(&mut x.normalize());
}
fn prepare_buffer<G: Group>(buf: &mut Vec<u8>, ctx: &Vec<u8>, input_ciphertexts: &Vec<EGCiphertext<G>>, output_ciphertexts: &Vec<EGCiphertext<G>>, pk: &PublicKey<G>) {
    let n = input_ciphertexts.len();
    assert_eq!(n, output_ciphertexts.len());
    buf.append(&mut ctx.clone());
    buf.append(&mut "|Groth05 shuffle proof".as_bytes().to_vec());
    for i in 0..pk.len() {
        append_group_elt::<G>(buf, &pk[i]);
    }
    for i in 0..n {
        append_ciphertext::<G>(buf, &input_ciphertexts[i]);
    }
    for i in 0..n {
        append_ciphertext::<G>(buf, &output_ciphertexts[i]);
    }
}

// Basic homomorphic operations on ciphertexts
fn add_ciphertexts<G: Group>(x: &EGCiphertext<G>, y: &EGCiphertext<G>) -> EGCiphertext<G> {
    x.iter().zip(y.iter()).map(|(x, y)| *x + y).collect::<Vec<_>>()
}

fn mul_ciphertext<G: Group>(x: &EGCiphertext<G>, y: &G::Scalar) -> EGCiphertext<G> {
    x.iter().map(|x| *x * y).collect::<Vec<_>>()
}

// Internal functions: shuffle of known content
pub type ProofShuffleKnownContent<G> = (
    (<G as Group>::Point, <G as Group>::Point, <G as Group>::Point),
    (Vec<<G as Group>::Scalar>, <G as Group>::Scalar, Vec<<G as Group>::Scalar>, <G as Group>::Scalar),
);

fn gen_shuffle_proof_known_content<G: Group, R: RngCore + CryptoRng>(
    c: &G::Point,
    m: &Vec<G::Scalar>,
    pi: &Vec<usize>,
    r: &G::Scalar,
    gens: &Vec<G::Point>,
    ctx: &Vec<u8>,
    rng: &mut R,
) -> ProofShuffleKnownContent<G> {
    let n = m.len();
    assert_eq!(n, pi.len());
    let pedersen = Pedersen::<G>::new_with_generators(gens.to_vec());
    debug_assert!({
        let m_pi = (0..n).map(|i| m[pi[i]]).collect::<Vec<_>>();
        let com = pedersen.commit(r, &m_pi);
        com == *c
    });
    // Get first challenge x, from verifier
    let mut buf = ctx.clone();
    append_group_elt::<G>(&mut buf, &c);
    for i in 0..n {
        append_scalar::<G>(&mut buf, &m[i]);
    }
    let x = G::hash_to_scalar(&buf);
    // Compute data for the first message of the prover
    let d = (0..n).map(|_| G::scalar_random(rng)).collect::<Vec<_>>();
    let delta = {
        let mut delta = (0..n).map(|_| G::scalar_random(rng)).collect::<Vec<_>>();
        delta[0] = d[0];
        delta[n - 1] = G::Scalar::from(0u64);
        delta
    };
    let mut a = vec![m[pi[0]] - &x];
    for i in 1..n {
        let tmp = a[i - 1] * &(m[pi[i]] - &x);
        a.push(tmp);
    }
    let a = a; // finished construction of a
    let rd = G::scalar_random(rng);
    let cd = pedersen.commit(&rd, &d);
    let mut minus_delta_d = (0..n - 1).map(|i| G::Scalar::from(0u64) - &(delta[i] * &d[i + 1])).collect::<Vec<_>>();
    minus_delta_d.push(G::Scalar::from(0u64)); // we put a zero at the end, to get a vector of length n, in order to please the precomputation FIXME: not needed!
    let r_delta = G::scalar_random(rng);
    let c_delta = pedersen.commit(&r_delta, &minus_delta_d);
    let mut formula_for_a = (0..n - 1).map(|i| delta[i + 1] - &((m[pi[i + 1]] - &x) * &delta[i]) - &(a[i] * &d[i + 1])).collect::<Vec<_>>();
    formula_for_a.push(G::Scalar::from(0u64));
    let ra = G::scalar_random(rng);
    let ca = pedersen.commit(&ra, &formula_for_a);
    // Compute second challenge e from verifier
    append_group_elt::<G>(&mut buf, &cd);
    append_group_elt::<G>(&mut buf, &c_delta);
    append_group_elt::<G>(&mut buf, &ca);
    let e = G::hash_to_scalar(&buf);
    // Compute response
    let f = (0..n).map(|i| e * &m[pi[i]] + &d[i]).collect();
    let z = e * r + &rd;
    let f_delta = (0..n - 1)
        .map(|i| e * &(delta[i + 1] - &((m[pi[i + 1]] - &x) * &delta[i]) - &(a[i] * &d[i + 1])) - &(delta[i] * &d[i + 1]))
        .collect::<Vec<_>>();
    let z_delta = e * &ra + &r_delta;
    ((cd, c_delta, ca), (f, z, f_delta, z_delta))
}
fn verify_shuffle_proof_known_content<G: Group>(c: &G::Point, m: &Vec<G::Scalar>, gens: &Vec<G::Point>, ctx: &Vec<u8>, proof: &ProofShuffleKnownContent<G>) -> bool {
    let pedersen = Pedersen::<G>::new_with_generators(gens.to_vec());
    let n = m.len();
    // Recompute challenges x and e from the verifier
    let mut buf = ctx.clone();
    append_group_elt::<G>(&mut buf, c);
    for i in 0..n {
        append_scalar::<G>(&mut buf, &m[i]);
    }
    let x = G::hash_to_scalar(&buf);
    let ((cd, c_delta, ca), (f, z, f_delta, z_delta)) = proof;
    append_group_elt::<G>(&mut buf, &cd);
    append_group_elt::<G>(&mut buf, &c_delta);
    append_group_elt::<G>(&mut buf, &ca);
    let e = G::hash_to_scalar(&buf);
    // Check conditions.
    let com = pedersen.commit(&z, &f);
    let check = *c * &e + &cd == com;
    if !check {
        return false;
    }
    let mut ff_delta = f_delta.clone();
    ff_delta.push(G::Scalar::from(0u64));
    let com = pedersen.commit(&z_delta, &ff_delta);
    let check = *ca * &e + &c_delta == com;
    if !check {
        return false;
    }
    let mut cap_f = vec![f[0] - &(e * &x)];
    let inv_e = G::scalar_inverse(&e).unwrap();
    debug_assert!(inv_e * &e == G::Scalar::from(1u64));
    for i in 1..n {
        let tmp = cap_f[i - 1] * &(f[i] - &(e * &x)) + &f_delta[i - 1];
        cap_f.push(tmp * &inv_e);
    }
    let cap_f = cap_f;
    let mut acc = e;
    for i in 0..n {
        acc = acc * &(m[i] - &x);
    }
    let check = acc == cap_f[n - 1];
    check
}

// Shuffle proof for a list of ciphertexts.
pub type ProofShuffle<G> = (
    (<G as Group>::Point, <G as Group>::Point, EGCiphertext<G>),
    (Vec<<G as Group>::Scalar>, <G as Group>::Scalar),
    ProofShuffleKnownContent<G>,
);

pub fn gen_shuffle_proof<G: Group, R: RngCore + CryptoRng>(
    input_ciphertexts: &Vec<EGCiphertext<G>>,
    output_ciphertexts: &Vec<EGCiphertext<G>>,
    pk: &PublicKey<G>,
    gens: &Vec<G::Point>,
    pi: &Vec<usize>,
    randomness: &Vec<G::Scalar>,
    ctx: &Vec<u8>,
    rng: &mut R,
) -> ProofShuffle<G> {
    // Sanity checks
    let n = input_ciphertexts.len();
    assert_eq!(n, output_ciphertexts.len());
    assert_eq!(n, pi.len());
    assert_eq!(n, randomness.len());
    let eg = ElGamal::<G>::new(input_ciphertexts[0].len() - 1);
    let pedersen = Pedersen::<G>::new_with_generators(gens.to_vec());
    for i in 0..n {
        debug_assert!({
            let id = vec![G::identity(); pk.len()];
            let c = eg.encrypt(pk, &randomness[i], &id);
            let mut check = true;
            for j in 0..c.len() {
                check = check && c[j] + &input_ciphertexts[pi[i]][j] == output_ciphertexts[i][j];
            }
            check
        })
    }
    // Prepare context to hash
    let mut buf = vec![];
    prepare_buffer::<G>(&mut buf, &ctx, &input_ciphertexts, &output_ciphertexts, pk);
    let d = (0..n).map(|_| G::scalar_random(rng)).collect::<Vec<_>>();
    let pi_as_scalars = pi.iter().map(|&x| G::Scalar::from(x as u64)).collect::<Vec<_>>();
    let r = G::scalar_random(rng);
    let c = pedersen.commit(&r, &pi_as_scalars);
    let minus_d = d.iter().map(|&x| G::Scalar::from(0) - &x).collect::<Vec<_>>();
    let rd = G::scalar_random(rng);
    let cd = pedersen.commit(&rd, &minus_d);
    let mut cap_ed: EGCiphertext<G> = vec![G::identity(); pk.len() + 1];
    for i in 0..n {
        let tmp = mul_ciphertext::<G>(&output_ciphertexts[i], &minus_d[i]);
        cap_ed = add_ciphertexts::<G>(&cap_ed, &tmp);
    }
    let cap_rd = G::scalar_random(rng);
    let cap_ed = eg.reencrypt(&pk, &cap_rd, &cap_ed);
    // Get challenge ti from verifier
    append_group_elt::<G>(&mut buf, &c);
    append_group_elt::<G>(&mut buf, &cd);
    append_ciphertext::<G>(&mut buf, &cap_ed);
    let mut t = vec![];
    let mut hasher = Shake128::default();
    hasher.update(buf.as_slice());
    let mut reader = hasher.finalize_xof();
    for _i in 0..n {
        let mut tmp = [0u8; 64]; // FIXME: this is not a good way to do it, here. Perhaps, we should share the code with indep. generators.
        reader.read_exact(&mut tmp).unwrap();
        let ti = G::hash_to_scalar(&tmp);
        t.push(ti);
    }
    let t = t; // non-mutable anymore
    // Continue the prover's part.
    let f = (0..n).map(|i| t[pi[i]] + &d[i]).collect::<Vec<_>>();
    let mut cap_z = cap_rd;
    for i in 0..n {
        cap_z = cap_z + &(t[pi[i]] * &randomness[i]);
    }
    let cap_z = cap_z; // non-mutable anymore
    // Get second challenge lambda, from verifier
    for i in 0..n {
        append_scalar::<G>(&mut buf, &f[i]);
    }
    append_scalar::<G>(&mut buf, &cap_z);
    let lambda = G::hash_to_scalar(&buf);

    // Ready to start the argument of knowledge of shuffle of known content (suffix _kc).
    let c_kc = c * &lambda + &cd + &pedersen.commit(&G::Scalar::from(0u64), &f);
    let m_kc = (0..n).map(|i| lambda * &G::Scalar::from(i as u64) + &t[i]).collect::<Vec<_>>();
    let rho_kc = lambda * &r + &rd;
    let proof_shuffle_known_content = gen_shuffle_proof_known_content::<G, R>(&c_kc, &m_kc, pi, &rho_kc, gens, &buf, rng);
    ((c, cd, cap_ed), (f, cap_z), proof_shuffle_known_content)
}

pub fn verify_shuffle_proof<G: Group>(
    input_ciphertexts: &Vec<EGCiphertext<G>>,
    output_ciphertexts: &Vec<EGCiphertext<G>>,
    pk: &PublicKey<G>,
    gens: &Vec<G::Point>,
    ctx: &Vec<u8>,
    proof: &ProofShuffle<G>,
) -> bool {
    let pedersen = Pedersen::<G>::new_with_generators(gens.to_vec());
    let eg = ElGamal::<G>::new(input_ciphertexts[0].len() - 1);
    let n = input_ciphertexts.len();
    assert_eq!(n, output_ciphertexts.len());
    let ((c, cd, cap_ed), (f, cap_z), proof_shuffle_known_content) = proof;
    // Recompute the challenges ti and lambda from the verifier
    let mut buf = vec![];
    prepare_buffer::<G>(&mut buf, &ctx, &input_ciphertexts, &output_ciphertexts, pk);
    append_group_elt::<G>(&mut buf, &c);
    append_group_elt::<G>(&mut buf, &cd);
    append_ciphertext::<G>(&mut buf, &cap_ed);
    let mut t = vec![];
    let mut hasher = Shake128::default();
    hasher.update(buf.as_slice());
    let mut reader = hasher.finalize_xof();
    for _i in 0..n {
        let mut tmp = [0u8; 64];
        reader.read_exact(&mut tmp).unwrap();
        let ti = G::hash_to_scalar(&tmp);
        t.push(ti);
    }
    let t = t; // non-mutable anymore
    for i in 0..n {
        append_scalar::<G>(&mut buf, &f[i]);
    }
    append_scalar::<G>(&mut buf, &cap_z);
    let lambda = G::hash_to_scalar(&buf);
    let c_kc = *c * &lambda + &cd + &pedersen.commit(&G::Scalar::from(0u64), &f);
    let m_kc = (0..n).map(|i| lambda * &G::Scalar::from(i as u64) + &t[i]).collect::<Vec<_>>();
    let check = verify_shuffle_proof_known_content::<G>(&c_kc, &m_kc, gens, &buf, &proof_shuffle_known_content);
    if !check {
        return false;
    }
    let mut acc = cap_ed.clone();
    for i in 0..n {
        let tmp = mul_ciphertext::<G>(&output_ciphertexts[i], &f[i]);
        acc = add_ciphertexts::<G>(&acc, &tmp);
        let tmp = mul_ciphertext::<G>(&input_ciphertexts[i], &(G::Scalar::from(0) - &t[i]));
        acc = add_ciphertexts::<G>(&acc, &tmp);
    }
    acc == eg.encrypt(pk, &cap_z, &vec![G::identity(); pk.len()])
}

#[cfg(test)]
mod tests {
    use crate::foundation::group::Group;
    use crate::foundation::group::ristretto::RistrettoGroup;
    use crate::protocols::groth05::EGCiphertext;
    use crate::protocols::groth05::ElGamal;
    use crate::protocols::groth05::random_permutation;
    use crate::protocols::groth05::shuffle;
    use crate::protocols::groth05::{gen_shuffle_proof, verify_shuffle_proof};
    use rand::rngs::ThreadRng;
    use rand::thread_rng;

    type G = RistrettoGroup;
    #[test]
    fn test_gen_perm() {
        let mut rng = thread_rng();
        let pi = random_permutation(10, &mut rng);
        assert_eq!(pi.len(), 10);
        assert_eq!(pi.iter().sum::<usize>(), 45);
        let mut pi_sorted = pi.clone();
        pi_sorted.sort();
        for i in 0usize..10 {
            assert_eq!(i, pi_sorted[i]);
        }
    }

    #[test]
    fn test_shuffle() {
        let k = 2;
        let n = 10;
        let mut rng = thread_rng();
        let eg = ElGamal::<G>::new(k);
        let (sk, pk) = eg.keygen(&mut rng);
        let plaintexts: Vec<_> = (0..n).map(|_| (0..k).map(|_| G::point_random(&mut rng)).collect::<Vec<_>>()).collect();
        let input_ciphertexts: Vec<EGCiphertext<G>> = plaintexts
            .iter()
            .map(|plaintext| {
                let r = G::scalar_random(&mut rng);
                let c = eg.encrypt(&pk, &r, &plaintext);
                c
            })
            .collect();
        let (output_ciphertexts, _randomness, pi) = shuffle::<G, ThreadRng>(&input_ciphertexts, &pk, &mut rng);
        let out_plaintexts: Vec<Vec<<RistrettoGroup as Group>::Point>> = output_ciphertexts.iter().map(|c| eg.decrypt(&sk, &c)).collect();
        for i in 0..n {
            assert_eq!(plaintexts[pi[i]], out_plaintexts[i]);
        }
    }

    #[test]
    fn test_prove_verify_shuffle() {
        let k = 2;
        let n = 10;
        let mut rng = thread_rng();
        let eg = ElGamal::<G>::new(k);
        let (_sk, pk) = eg.keygen(&mut rng);
        let ctx = "Test Groth05 shuffle proof".as_bytes().to_vec();
        let gens = G::independent_generators(n, &ctx);
        let plaintexts: Vec<_> = (0..n).map(|_| (0..k).map(|_| G::point_random(&mut rng)).collect::<Vec<_>>()).collect();
        let input_ciphertexts: Vec<EGCiphertext<G>> = plaintexts
            .iter()
            .map(|plaintext| {
                let r = G::scalar_random(&mut rng);
                let c = eg.encrypt(&pk, &r, &plaintext);
                c
            })
            .collect();
        let (output_ciphertexts, randomness, pi) = shuffle::<G, ThreadRng>(&input_ciphertexts, &pk, &mut rng);
        let proof = gen_shuffle_proof::<G, ThreadRng>(&input_ciphertexts, &output_ciphertexts, &pk, &gens, &pi, &randomness, &ctx, &mut rng);
        assert!(verify_shuffle_proof::<G>(&input_ciphertexts, &output_ciphertexts, &pk, &gens, &ctx, &proof));
    }
}
