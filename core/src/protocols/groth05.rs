use crate::foundation::group::Group;
use crate::primitives::encryption::{Ciphertext, PublicKey};
use curve25519_dalek::Scalar;
use rand_core::{CryptoRng, RngCore};

pub fn random_integer<R: RngCore + CryptoRng>(n: usize, rng: &mut R) -> usize {
    let pow2 = n.next_power_of_two();
    loop {
        let x = rng.next_u64() as usize;
        let x = x % pow2;
        if x < n {
            return x;
        }
    }
}

pub fn random_permutation<R: RngCore + CryptoRng>(n: usize, rng: &mut R) -> Vec<usize> {
    let mut pi = (0..n).collect::<Vec<_>>();
    for i in 0..n {
        let offset = random_integer(n - i, rng);
        pi.swap(i, i + offset);
    }
    pi
}

pub type EGCiphertext<G: Group> = Vec<G::Point>;

// Returns
// - new ciphertexts
// - the permutation that has been used
// - the randomness that has been used
pub fn shuffle<G: Group, R: RngCore + CryptoRng>(input_ciphertexts: &Vec<EGCiphertext<G>>, pk: &PublicKey<G>, rng: &mut R) -> (Vec<Ciphertext>, Vec<Scalar>, Vec<usize>) {
    let n = input_ciphertexts.len();
    let pi = random_permutation(n, rng);
    let (res, r) = shuffle_with_perm(&input_ciphertexts, &pi, pk, rng);
    (res, r, pi)
}

pub fn shuffle_with_perm<R: RngCore + CryptoRng>(input_ciphertexts: &Vec<Ciphertext>, pi: &Vec<usize>, pk: &GroupElt, rng: &mut R) -> (Vec<Ciphertext>, Vec<Scalar>) {
    let n = input_ciphertexts.len();
    assert_eq!(n, pi.len());
    let mut res = vec![Ciphertext::default(); n];
    let mut r = vec![Scalar::default(); n];
    for i in 0..n {
        let j = pi[i];
        (res[i], r[i]) = reencrypt(pk, &input_ciphertexts[j], rng);
    }
    (res, r)
}

pub fn dble_shuffle<R: RngCore + CryptoRng>(
    input_ciphertexts_1: &Vec<Ciphertext>,
    input_ciphertexts_2: &Vec<Ciphertext>,
    pk1: &GroupElt,
    pk2: &GroupElt,
    rng: &mut R,
) -> (Vec<Ciphertext>, Vec<Scalar>, Vec<Ciphertext>, Vec<Scalar>, Vec<usize>) {
    let n = input_ciphertexts_1.len();
    assert_eq!(n, input_ciphertexts_2.len());
    let pi = random_permutation(n, rng);
    let (res1, r1) = shuffle_with_perm(&input_ciphertexts_1, &pi, pk1, rng);
    let (res2, r2) = shuffle_with_perm(&input_ciphertexts_2, &pi, pk2, rng);
    (res1, r1, res2, r2, pi)
}

pub fn plain_multi_shuffle<R: RngCore + CryptoRng>(input_ciphertexts: &Vec<Vec<Ciphertext>>, pk: &GroupElt, rng: &mut R) -> (Vec<Vec<Ciphertext>>, Vec<Vec<Scalar>>, Vec<usize>) {
    let n_b = input_ciphertexts.len();
    let n_c = input_ciphertexts[0].len(); // number of ciphertexts in each ballot.
    input_ciphertexts.iter().for_each(|x| assert_eq!(x.len(), n_c));
    let pi = random_permutation(n_b, rng);
    let mut res_c = vec![];
    let mut res_rand = vec![];
    for i in 0..n_b {
        let j = pi[i];
        let mut new_bal = vec![];
        let mut rand = vec![];
        for k in 0..n_c {
            let (c, r) = reencrypt(pk, &input_ciphertexts[j][k], rng);
            new_bal.push(c);
            rand.push(r);
        }
        res_c.push(new_bal);
        res_rand.push(rand);
    }
    (res_c, res_rand, pi)
}

pub fn dble_shuffle_exp<R: RngCore + CryptoRng>(
    input_ciphertexts_1: &Vec<Ciphertext>,
    input_ciphertexts_2: &Vec<Ciphertext>,
    pk1: &GroupElt,
    pk2: &GroupElt,
    x: &Scalar,
    rng: &mut R,
) -> (Vec<Ciphertext>, Vec<Scalar>, Vec<Ciphertext>, Vec<Scalar>, Vec<usize>) {
    let n = input_ciphertexts_1.len();
    assert_eq!(n, input_ciphertexts_2.len());
    let pi = random_permutation(n, rng);
    let intermediate_ciphertexts_2 = input_ciphertexts_2.iter().map(|&c| mul_ciphertext(&c, &x)).collect::<Vec<_>>();
    let (res1, r1) = shuffle_with_perm(&input_ciphertexts_1, &pi, pk1, rng);
    let (res2, r2) = shuffle_with_perm(&intermediate_ciphertexts_2, &pi, pk2, rng);
    (res1, r1, res2, r2, pi)
}

pub fn multi_shuffle<R: RngCore + CryptoRng>(input_ciphertexts: &Vec<MultiCiphertext>, pk: &Vec<GroupElt>, rng: &mut R) -> (Vec<MultiCiphertext>, Vec<Scalar>, Vec<usize>) {
    let n = input_ciphertexts.len();
    let pi = random_permutation(n, rng);
    let mut res = vec![MultiCiphertext::default(); n];
    let mut r = vec![Scalar::default(); n];
    for i in 0..n {
        let j = pi[i];
        (res[i], r[i]) = multi_reencrypt(pk, &input_ciphertexts[j], rng);
    }
    (res, r, pi)
}

fn append_group_elt(buf: &mut Vec<u8>, x: &GroupElt) {
    buf.push(b'|');
    buf.append(&mut x.compress().to_bytes().to_vec());
}
fn append_ciphertext(buf: &mut Vec<u8>, x: &Ciphertext) {
    append_group_elt(buf, &x.0);
    append_group_elt(buf, &x.1);
}
fn append_multi_ciphertext(buf: &mut Vec<u8>, x: &MultiCiphertext) {
    append_group_elt(buf, &x.0);
    for xx in &x.1 {
        append_group_elt(buf, &xx);
    }
}
fn append_scalar(buf: &mut Vec<u8>, x: &Scalar) {
    buf.push(b'|');
    buf.append(&mut x.to_bytes().to_vec());
}
fn prepare_buffer(buf: &mut Vec<u8>, ctx: &Vec<u8>, input_ciphertexts: &Vec<Ciphertext>, output_ciphertexts: &Vec<Ciphertext>, pk: &GroupElt) {
    let n = input_ciphertexts.len();
    assert_eq!(n, output_ciphertexts.len());
    buf.append(&mut ctx.clone());
    buf.append(&mut "|Groth05 shuffle proof".as_bytes().to_vec());
    append_group_elt(buf, pk);
    for i in 0..n {
        append_ciphertext(buf, &input_ciphertexts[i]);
    }
    for i in 0..n {
        append_ciphertext(buf, &output_ciphertexts[i]);
    }
}
fn plain_multi_prepare_buffer(buf: &mut Vec<u8>, ctx: &Vec<u8>, input_ciphertexts: &Vec<Vec<Ciphertext>>, output_ciphertexts: &Vec<Vec<Ciphertext>>, pk: &GroupElt) {
    let n = input_ciphertexts.len();
    let n_c = input_ciphertexts[0].len();
    assert_eq!(n, output_ciphertexts.len());
    buf.append(&mut ctx.clone());
    buf.append(&mut "|Groth05 shuffle proof".as_bytes().to_vec());
    append_group_elt(buf, pk);
    for i in 0..n {
        for j in 0..n_c {
            append_ciphertext(buf, &input_ciphertexts[i][j]);
        }
    }
    for i in 0..n {
        for j in 0..n_c {
            append_ciphertext(buf, &output_ciphertexts[i][j]);
        }
    }
}
fn multi_prepare_buffer(buf: &mut Vec<u8>, ctx: &Vec<u8>, input_ciphertexts: &Vec<MultiCiphertext>, output_ciphertexts: &Vec<MultiCiphertext>, pk: &Vec<GroupElt>) {
    let n = input_ciphertexts.len();
    assert_eq!(n, output_ciphertexts.len());
    buf.append(&mut ctx.clone());
    buf.append(&mut "|Groth05 shuffle proof".as_bytes().to_vec());
    for ppk in pk {
        append_group_elt(buf, ppk);
    }
    for i in 0..n {
        append_multi_ciphertext(buf, &input_ciphertexts[i]);
    }
    for i in 0..n {
        append_multi_ciphertext(buf, &output_ciphertexts[i]);
    }
}
pub type ProofShuffleKnownContent = ((GroupElt, GroupElt, GroupElt), (Vec<Scalar>, Scalar, Vec<Scalar>, Scalar));
pub type ProofShuffle = ((GroupElt, GroupElt, Ciphertext), (Vec<Scalar>, Scalar), ProofShuffleKnownContent);
pub type ProofMultiShuffle = ((GroupElt, GroupElt, MultiCiphertext), (Vec<Scalar>, Scalar), ProofShuffleKnownContent);
pub type ProofDbleShuffle = ((GroupElt, GroupElt, Ciphertext, Ciphertext), (Vec<Scalar>, Scalar, Scalar), ProofShuffleKnownContent);
pub type ProofPlainMultiShuffle = ((GroupElt, GroupElt, Vec<Ciphertext>), (Vec<Scalar>, Vec<Scalar>), ProofShuffleKnownContent);
pub type ProofDbleShuffleExp = (
    (GroupElt, GroupElt, Ciphertext, GroupElt, GroupElt, GroupElt, GroupElt, GroupElt, GroupElt, GroupElt),
    (Vec<Scalar>, Scalar, Scalar, GroupElt, GroupElt),
    ProofShuffleKnownContent,
    (Scalar, Scalar, Scalar, Scalar, Scalar),
);

// TODO: refactor the code below, to avoid duplications?

// Warning: compared to eprint 2005/246, indices are from 0 to n-1, not 1 to n
pub fn gen_shuffle_proof<R: RngCore + CryptoRng>(
    input_ciphertexts: &Vec<Ciphertext>,
    output_ciphertexts: &Vec<Ciphertext>,
    pk: &GroupElt,
    prec_gens: &VartimeRistrettoPrecomputation,
    pi: &Vec<usize>,
    randomness: &Vec<Scalar>,
    ctx: &Vec<u8>,
    rng: &mut R,
) -> ProofShuffle {
    // Sanity checks
    let n = input_ciphertexts.len();
    assert_eq!(n, output_ciphertexts.len());
    assert_eq!(n, pi.len());
    assert_eq!(n, randomness.len());
    for i in 0..n {
        debug_assert!({
            let c = encrypt_with_rand(pk, &GroupElt::identity(), &randomness[i]);
            c.0 + input_ciphertexts[pi[i]].0 == output_ciphertexts[i].0 && c.1 + input_ciphertexts[pi[i]].1 == output_ciphertexts[i].1
        })
    }
    // Prepare context to hash
    let mut buf = vec![];
    prepare_buffer(&mut buf, &ctx, &input_ciphertexts, &output_ciphertexts, pk);
    let d = (0..n).map(|_| Scalar::random(rng)).collect::<Vec<_>>();
    let pi_as_scalars = pi.iter().map(|&x| Scalar::from(x as u64)).collect::<Vec<_>>();
    let (c, r) = commit_with_precomp(&pi_as_scalars, prec_gens, rng);
    let minus_d = d.iter().map(|&x| -x).collect::<Vec<_>>();
    let (cd, rd) = commit_with_precomp(&minus_d, prec_gens, rng);
    let mut cap_ed: Ciphertext = (GroupElt::identity(), GroupElt::identity());
    for i in 0..n {
        let tmp = mul_ciphertext(&output_ciphertexts[i], &minus_d[i]);
        cap_ed = add_ciphertexts(&cap_ed, &tmp);
    }
    let (cap_ed, cap_rd) = reencrypt(pk, &cap_ed, rng);
    // Get challenge ti from verifier
    append_group_elt(&mut buf, &c);
    append_group_elt(&mut buf, &cd);
    append_ciphertext(&mut buf, &cap_ed);
    let mut t = vec![];
    let mut hasher = Shake128::default();
    hasher.update(buf.as_slice());
    let mut reader = hasher.finalize_xof();
    for _i in 0..n {
        let mut tmp = [0u8; 64];
        reader.read_exact(&mut tmp).unwrap();
        let ti = Scalar::from_bytes_mod_order_wide(&tmp);
        t.push(ti);
    }
    let t = t; // non-mutable anymore
    // Continue the prover's part.
    let f = (0..n).map(|i| t[pi[i]] + d[i]).collect::<Vec<_>>();
    let mut cap_z = cap_rd;
    for i in 0..n {
        cap_z = cap_z + t[pi[i]] * randomness[i];
    }
    let cap_z = cap_z; // non-mutable anymore
    // Get second challenge lambda, from verifier
    for i in 0..n {
        append_scalar(&mut buf, &f[i]);
    }
    append_scalar(&mut buf, &cap_z);
    let lambda = Scalar::hash_from_bytes::<Sha3_512>(&buf);

    // Ready to start the argument of knowledge of shuffle of known content (suffix _kc).
    let c_kc = lambda * c + cd + commit_with_precomp_rand(&f, &Scalar::from(0u64), prec_gens);
    let m_kc = (0..n).map(|i| lambda * Scalar::from(i as u64) + t[i]).collect::<Vec<_>>();
    let rho_kc = lambda * r + rd;
    let proof_shuffle_known_content = gen_shuffle_proof_known_content(&c_kc, &m_kc, pi, &rho_kc, prec_gens, &buf, rng);
    ((c, cd, cap_ed), (f, cap_z), proof_shuffle_known_content)
}
pub fn gen_dble_shuffle_proof<R: RngCore + CryptoRng>(
    input_ciphertexts1: &Vec<Ciphertext>,
    randomness1: &Vec<Scalar>,
    output_ciphertexts1: &Vec<Ciphertext>,
    input_ciphertexts2: &Vec<Ciphertext>,
    randomness2: &Vec<Scalar>,
    output_ciphertexts2: &Vec<Ciphertext>,
    pk1: &GroupElt,
    pk2: &GroupElt,
    prec_gens: &VartimeRistrettoPrecomputation,
    pi: &Vec<usize>,
    ctx: &Vec<u8>,
    rng: &mut R,
) -> ProofDbleShuffle {
    // Sanity checks
    let n = input_ciphertexts1.len();
    assert_eq!(n, output_ciphertexts1.len());
    assert_eq!(n, randomness1.len());
    assert_eq!(n, input_ciphertexts2.len());
    assert_eq!(n, output_ciphertexts2.len());
    assert_eq!(n, randomness2.len());
    assert_eq!(n, pi.len());
    for i in 0..n {
        debug_assert!({
            let c = encrypt_with_rand(pk1, &GroupElt::identity(), &randomness1[i]);
            c.0 + input_ciphertexts1[pi[i]].0 == output_ciphertexts1[i].0 && c.1 + input_ciphertexts1[pi[i]].1 == output_ciphertexts1[i].1
        });
        debug_assert!({
            let c = encrypt_with_rand(pk2, &GroupElt::identity(), &randomness2[i]);
            c.0 + input_ciphertexts2[pi[i]].0 == output_ciphertexts2[i].0 && c.1 + input_ciphertexts2[pi[i]].1 == output_ciphertexts2[i].1
        })
    }
    // Prepare context to hash
    let mut buf = vec![];
    prepare_buffer(&mut buf, &ctx, &input_ciphertexts1, &output_ciphertexts1, pk1);
    prepare_buffer(&mut buf, &ctx, &input_ciphertexts2, &output_ciphertexts2, pk2);
    let d = (0..n).map(|_| Scalar::random(rng)).collect::<Vec<_>>();
    let pi_as_scalars = pi.iter().map(|&x| Scalar::from(x as u64)).collect::<Vec<_>>();
    let (c, r) = commit_with_precomp(&pi_as_scalars, prec_gens, rng);
    let minus_d = d.iter().map(|&x| -x).collect::<Vec<_>>();
    let (cd, rd) = commit_with_precomp(&minus_d, prec_gens, rng);
    let mut cap_ed1: Ciphertext = (GroupElt::identity(), GroupElt::identity());
    for i in 0..n {
        let tmp = mul_ciphertext(&output_ciphertexts1[i], &minus_d[i]);
        cap_ed1 = add_ciphertexts(&cap_ed1, &tmp);
    }
    let (cap_ed1, cap_rd1) = reencrypt(pk1, &cap_ed1, rng);
    let mut cap_ed2: Ciphertext = (GroupElt::identity(), GroupElt::identity());
    for i in 0..n {
        let tmp = mul_ciphertext(&output_ciphertexts2[i], &minus_d[i]);
        cap_ed2 = add_ciphertexts(&cap_ed2, &tmp);
    }
    let (cap_ed2, cap_rd2) = reencrypt(pk2, &cap_ed2, rng);
    // Get challenge ti from verifier
    append_group_elt(&mut buf, &c);
    append_group_elt(&mut buf, &cd);
    append_ciphertext(&mut buf, &cap_ed1);
    append_ciphertext(&mut buf, &cap_ed2);
    let mut t = vec![];
    let mut hasher = Shake128::default();
    hasher.update(buf.as_slice());
    let mut reader = hasher.finalize_xof();
    for _i in 0..n {
        let mut tmp = [0u8; 64];
        reader.read_exact(&mut tmp).unwrap();
        let ti = Scalar::from_bytes_mod_order_wide(&tmp);
        t.push(ti);
    }
    let t = t; // non-mutable anymore
    // Continue the prover's part.
    let f = (0..n).map(|i| t[pi[i]] + d[i]).collect::<Vec<_>>();
    let mut cap_z1 = cap_rd1;
    for i in 0..n {
        cap_z1 = cap_z1 + t[pi[i]] * randomness1[i];
    }
    let cap_z1 = cap_z1; // non-mutable anymore
    let mut cap_z2 = cap_rd2;
    for i in 0..n {
        cap_z2 = cap_z2 + t[pi[i]] * randomness2[i];
    }
    let cap_z2 = cap_z2; // non-mutable anymore
    // Get second challenge lambda, from verifier
    for i in 0..n {
        append_scalar(&mut buf, &f[i]);
    }
    append_scalar(&mut buf, &cap_z1);
    append_scalar(&mut buf, &cap_z2);
    let lambda = Scalar::hash_from_bytes::<Sha3_512>(&buf);

    // Ready to start the argument of knowledge of shuffle of known content (suffix _kc).
    let c_kc = lambda * c + cd + commit_with_precomp_rand(&f, &Scalar::from(0u64), prec_gens);
    let m_kc = (0..n).map(|i| lambda * Scalar::from(i as u64) + t[i]).collect::<Vec<_>>();
    let rho_kc = lambda * r + rd;
    let proof_shuffle_known_content = gen_shuffle_proof_known_content(&c_kc, &m_kc, pi, &rho_kc, prec_gens, &buf, rng);
    ((c, cd, cap_ed1, cap_ed2), (f, cap_z1, cap_z2), proof_shuffle_known_content)
}

// Each ballot is a vector of ciphertexts, for a common public key.
pub fn gen_plain_multi_shuffle_proof<R: RngCore + CryptoRng>(
    input_ciphertexts: &Vec<Vec<Ciphertext>>,
    randomness: &Vec<Vec<Scalar>>,
    output_ciphertexts: &Vec<Vec<Ciphertext>>,
    pk: &GroupElt,
    prec_gens: &VartimeRistrettoPrecomputation,
    pi: &Vec<usize>,
    ctx: &Vec<u8>,
    rng: &mut R,
) -> ProofPlainMultiShuffle {
    // Sanity checks
    let n_b = input_ciphertexts.len(); // number of ballots
    assert_eq!(n_b, output_ciphertexts.len());
    assert_eq!(n_b, randomness.len());
    let n_c = input_ciphertexts[0].len(); // number of ciphertexts per ballot
    input_ciphertexts.iter().for_each(|x| assert_eq!(x.len(), n_c));
    output_ciphertexts.iter().for_each(|x| assert_eq!(x.len(), n_c));
    randomness.iter().for_each(|x| assert_eq!(x.len(), n_c));
    assert_eq!(n_b, pi.len());
    for i in 0..n_b {
        for j in 0..n_c {
            debug_assert!({
                let c = encrypt_with_rand(pk, &GroupElt::identity(), &randomness[i][j]);
                c.0 + input_ciphertexts[pi[i]][j].0 == output_ciphertexts[i][j].0 && c.1 + input_ciphertexts[pi[i]][j].1 == output_ciphertexts[i][j].1
            });
            debug_assert!({
                let c = encrypt_with_rand(pk, &GroupElt::identity(), &randomness[i][j]);
                c.0 + input_ciphertexts[pi[i]][j].0 == output_ciphertexts[i][j].0 && c.1 + input_ciphertexts[pi[i]][j].1 == output_ciphertexts[i][j].1
            })
        }
    }
    // Prepare context to hash
    let mut buf = vec![];
    plain_multi_prepare_buffer(&mut buf, &ctx, &input_ciphertexts, &output_ciphertexts, pk);
    let d = (0..n_b).map(|_| Scalar::random(rng)).collect::<Vec<_>>();
    let pi_as_scalars = pi.iter().map(|&x| Scalar::from(x as u64)).collect::<Vec<_>>();
    let (c, r) = commit_with_precomp(&pi_as_scalars, prec_gens, rng);
    let minus_d = d.iter().map(|&x| -x).collect::<Vec<_>>();
    let (cd, rd) = commit_with_precomp(&minus_d, prec_gens, rng);
    let mut v_cap_ed: Vec<Ciphertext> = vec![];
    let mut v_cap_rd: Vec<Scalar> = vec![];
    for j in 0..n_c {
        let mut cap_ed: Ciphertext = (GroupElt::identity(), GroupElt::identity());
        for i in 0..n_b {
            let tmp = mul_ciphertext(&output_ciphertexts[i][j], &minus_d[i]);
            cap_ed = add_ciphertexts(&cap_ed, &tmp);
        }
        let (cap_ed, cap_rd) = reencrypt(pk, &cap_ed, rng);
        v_cap_ed.push(cap_ed);
        v_cap_rd.push(cap_rd);
    }

    // Get challenge ti from verifier
    append_group_elt(&mut buf, &c);
    append_group_elt(&mut buf, &cd);
    for j in 0..n_c {
        append_ciphertext(&mut buf, &v_cap_ed[j]);
    }
    let mut t = vec![];
    let mut hasher = Shake128::default();
    hasher.update(buf.as_slice());
    let mut reader = hasher.finalize_xof();
    for _i in 0..n_b {
        let mut tmp = [0u8; 64];
        reader.read_exact(&mut tmp).unwrap();
        let ti = Scalar::from_bytes_mod_order_wide(&tmp);
        t.push(ti);
    }
    let t = t; // non-mutable anymore

    // Continue the prover's part.
    let f = (0..n_b).map(|i| t[pi[i]] + d[i]).collect::<Vec<_>>();
    let mut v_cap_z = vec![];
    for j in 0..n_c {
        let mut cap_z = v_cap_rd[j];
        for i in 0..n_b {
            cap_z = cap_z + t[pi[i]] * randomness[i][j];
        }
        v_cap_z.push(cap_z);
    }

    // Get second challenge lambda, from verifier
    for i in 0..n_b {
        append_scalar(&mut buf, &f[i]);
    }
    for j in 0..n_c {
        append_scalar(&mut buf, &v_cap_z[j]);
    }
    let lambda = Scalar::hash_from_bytes::<Sha3_512>(&buf);

    // Ready to start the argument of knowledge of shuffle of known content (suffix _kc).
    let c_kc = lambda * c + cd + commit_with_precomp_rand(&f, &Scalar::from(0u64), prec_gens);
    let m_kc = (0..n_b).map(|i| lambda * Scalar::from(i as u64) + t[i]).collect::<Vec<_>>();
    let rho_kc = lambda * r + rd;
    let proof_shuffle_known_content = gen_shuffle_proof_known_content(&c_kc, &m_kc, pi, &rho_kc, prec_gens, &buf, rng);
    ((c, cd, v_cap_ed), (f, v_cap_z), proof_shuffle_known_content)
}
pub fn gen_dble_shuffle_exp_proof<R: RngCore + CryptoRng>(
    input_ciphertexts1: &Vec<Ciphertext>,
    randomness1: &Vec<Scalar>,
    output_ciphertexts1: &Vec<Ciphertext>,
    input_ciphertexts2: &Vec<Ciphertext>,
    randomness2: &Vec<Scalar>,
    output_ciphertexts2: &Vec<Ciphertext>,
    pk1: &GroupElt,
    pk2: &GroupElt,
    x: &Scalar,
    cap_x: &GroupElt,
    prec_gens: &VartimeRistrettoPrecomputation,
    gens: &Vec<GroupElt>,
    pi: &Vec<usize>,
    ctx: &Vec<u8>,
    rng: &mut R,
) -> ProofDbleShuffleExp {
    // Sanity checks
    let n = input_ciphertexts1.len();
    assert_eq!(n, output_ciphertexts1.len());
    assert_eq!(n, randomness1.len());
    assert_eq!(n, input_ciphertexts2.len());
    assert_eq!(n, output_ciphertexts2.len());
    assert_eq!(n, randomness2.len());
    assert_eq!(n, pi.len());
    debug_assert_eq!(x * RISTRETTO_BASEPOINT_TABLE, *cap_x);
    for i in 0..n {
        debug_assert!({
            let c = encrypt_with_rand(pk1, &GroupElt::identity(), &randomness1[i]);
            c.0 + input_ciphertexts1[pi[i]].0 == output_ciphertexts1[i].0 && c.1 + input_ciphertexts1[pi[i]].1 == output_ciphertexts1[i].1
        });
        debug_assert!({
            let c = encrypt_with_rand(pk2, &GroupElt::identity(), &randomness2[i]);
            c.0 + x * input_ciphertexts2[pi[i]].0 == output_ciphertexts2[i].0 && c.1 + x * input_ciphertexts2[pi[i]].1 == output_ciphertexts2[i].1
        })
    }
    // Prepare context to hash
    let mut buf = vec![];
    prepare_buffer(&mut buf, &ctx, &input_ciphertexts1, &output_ciphertexts1, pk1);
    prepare_buffer(&mut buf, &ctx, &input_ciphertexts2, &output_ciphertexts2, pk2);
    append_group_elt(&mut buf, cap_x);
    let d = (0..n).map(|_| Scalar::random(rng)).collect::<Vec<_>>();
    let pi_as_scalars = pi.iter().map(|&x| Scalar::from(x as u64)).collect::<Vec<_>>();
    let (c, r) = commit_with_precomp(&pi_as_scalars, prec_gens, rng);
    let minus_d = d.iter().map(|&x| -x).collect::<Vec<_>>();
    let (cd, rd) = commit_with_precomp(&minus_d, prec_gens, rng);
    let r_u = Scalar::random(rng);
    let r_v = Scalar::random(rng);
    let cap_rd2 = Scalar::random(rng);
    let mut cap_ud = &(r_u + cap_rd2) * RISTRETTO_BASEPOINT_TABLE;
    for i in 0..n {
        let tmp = minus_d[i] * output_ciphertexts2[i].0;
        cap_ud = cap_ud + tmp;
    }
    let mut cap_vd = &r_v * RISTRETTO_BASEPOINT_TABLE + cap_rd2 * pk2;
    for i in 0..n {
        let tmp = minus_d[i] * output_ciphertexts2[i].1;
        cap_vd = cap_vd + tmp;
    }
    let mut cap_ed1: Ciphertext = (GroupElt::identity(), GroupElt::identity());
    for i in 0..n {
        let tmp = mul_ciphertext(&output_ciphertexts1[i], &minus_d[i]);
        cap_ed1 = add_ciphertexts(&cap_ed1, &tmp);
    }
    let (cap_ed1, cap_rd1) = reencrypt(pk1, &cap_ed1, rng);
    let d_x = Scalar::random(rng);
    let cap_d = &d_x * RISTRETTO_BASEPOINT_TABLE;
    let d_u = Scalar::random(rng);
    let d_v = Scalar::random(rng);
    let (cap_c1u, r1u) = commit(&vec![r_u], gens, rng);
    let (cap_c2u, r2u) = commit(&vec![d_u], gens, rng);
    let (cap_c1v, r1v) = commit(&vec![r_v], gens, rng);
    let (cap_c2v, r2v) = commit(&vec![d_v], gens, rng);

    // Get challenge ti from verifier
    append_group_elt(&mut buf, &c);
    append_group_elt(&mut buf, &cd);
    append_ciphertext(&mut buf, &cap_ed1);
    append_group_elt(&mut buf, &cap_ud);
    append_group_elt(&mut buf, &cap_vd);
    append_group_elt(&mut buf, &cap_d);
    append_group_elt(&mut buf, &cap_c1u);
    append_group_elt(&mut buf, &cap_c2u);
    append_group_elt(&mut buf, &cap_c1v);
    append_group_elt(&mut buf, &cap_c2v);
    let mut t = vec![];
    let mut hasher = Shake128::default();
    hasher.update(buf.as_slice());
    let mut reader = hasher.finalize_xof();
    for _i in 0..n {
        let mut tmp = [0u8; 64];
        reader.read_exact(&mut tmp).unwrap();
        let ti = Scalar::from_bytes_mod_order_wide(&tmp);
        t.push(ti);
    }
    let t = t; // non-mutable anymore

    // Continue the prover's part.
    let fi = (0..n).map(|i| t[pi[i]] + d[i]).collect::<Vec<_>>();
    let mut cap_z1 = cap_rd1;
    for i in 0..n {
        cap_z1 = cap_z1 + t[pi[i]] * randomness1[i];
    }
    let cap_z1 = cap_z1; // non-mutable anymore
    let mut cap_z2 = cap_rd2;
    for i in 0..n {
        cap_z2 = cap_z2 + t[pi[i]] * randomness2[i];
    }
    let cap_z2 = cap_z2; // non-mutable anymore
    let mut cap_u = &d_u * RISTRETTO_BASEPOINT_TABLE;
    for i in 0..n {
        let tmp = (t[i] * d_x) * input_ciphertexts2[i].0;
        cap_u = cap_u + tmp;
    }
    let mut cap_v = &d_v * RISTRETTO_BASEPOINT_TABLE;
    for i in 0..n {
        let tmp = (t[i] * d_x) * input_ciphertexts2[i].1;
        cap_v = cap_v + tmp;
    }

    // Get challenges lambda and e, from verifier
    for i in 0..n {
        append_scalar(&mut buf, &fi[i]);
    }
    append_scalar(&mut buf, &cap_z1);
    append_scalar(&mut buf, &cap_z2);
    append_group_elt(&mut buf, &cap_u);
    append_group_elt(&mut buf, &cap_v);
    let lambda = Scalar::hash_from_bytes::<Sha3_512>(&buf);
    append_scalar(&mut buf, &lambda);
    let e = Scalar::hash_from_bytes::<Sha3_512>(&buf);

    // Ready to start the argument of knowledge of shuffle of known content (suffix _kc).
    let c_kc = lambda * c + cd + commit_with_precomp_rand(&fi, &Scalar::from(0u64), prec_gens);
    let m_kc = (0..n).map(|i| lambda * Scalar::from(i as u64) + t[i]).collect::<Vec<_>>();
    let rho_kc = lambda * r + rd;
    let proof_shuffle_known_content = gen_shuffle_proof_known_content(&c_kc, &m_kc, pi, &rho_kc, prec_gens, &buf, rng);

    // Final responses from prover.
    let f = e * x + d_x;
    let f_u = e * r_u + d_u;
    let f_v = e * r_v + d_v;
    let z_u = e * r1u + r2u;
    let z_v = e * r1v + r2v;
    (
        (c, cd, cap_ed1, cap_ud, cap_vd, cap_d, cap_c1u, cap_c2u, cap_c1v, cap_c2v),
        (fi, cap_z1, cap_z2, cap_u, cap_v),
        proof_shuffle_known_content,
        (f, f_u, f_v, z_u, z_v),
    )
}

pub fn gen_multi_shuffle_proof<R: RngCore + CryptoRng>(
    input_ciphertexts: &Vec<MultiCiphertext>,
    output_ciphertexts: &Vec<MultiCiphertext>,
    pk: &Vec<GroupElt>,
    prec_gens: &VartimeRistrettoPrecomputation,
    pi: &Vec<usize>,
    randomness: &Vec<Scalar>,
    ctx: &Vec<u8>,
    rng: &mut R,
) -> ProofMultiShuffle {
    // Sanity checks
    let n = input_ciphertexts.len();
    assert_eq!(n, output_ciphertexts.len());
    assert_eq!(n, pi.len());
    assert_eq!(n, randomness.len());
    for i in 0..n {
        debug_assert!({
            let id = vec![GroupElt::identity(); pk.len()];
            let c = multi_encrypt_with_rand(pk, &id, &randomness[i]);
            let check0 = c.0 + input_ciphertexts[pi[i]].0 == output_ciphertexts[i].0;
            let mut check1 = true;
            for j in 0..pk.len() {
                check1 = check1 && c.1[j] + input_ciphertexts[pi[i]].1[j] == output_ciphertexts[i].1[j];
            }
            check0 && check1
        })
    }
    // Prepare context to hash
    let mut buf = vec![];
    multi_prepare_buffer(&mut buf, &ctx, &input_ciphertexts, &output_ciphertexts, pk);
    let d = (0..n).map(|_| Scalar::random(rng)).collect::<Vec<_>>();
    let pi_as_scalars = pi.iter().map(|&x| Scalar::from(x as u64)).collect::<Vec<_>>();
    let (c, r) = commit_with_precomp(&pi_as_scalars, prec_gens, rng);
    let minus_d = d.iter().map(|&x| -x).collect::<Vec<_>>();
    let (cd, rd) = commit_with_precomp(&minus_d, prec_gens, rng);
    let mut cap_ed: MultiCiphertext = (GroupElt::identity(), vec![GroupElt::identity(); pk.len()]);
    for i in 0..n {
        let tmp = mul_multi_ciphertext(&output_ciphertexts[i], &minus_d[i]);
        cap_ed = add_multi_ciphertexts(&cap_ed, &tmp);
    }
    let (cap_ed, cap_rd) = multi_reencrypt(pk, &cap_ed, rng);
    // Get challenge ti from verifier
    append_group_elt(&mut buf, &c);
    append_group_elt(&mut buf, &cd);
    append_multi_ciphertext(&mut buf, &cap_ed);
    let mut t = vec![];
    let mut hasher = Shake128::default();
    hasher.update(buf.as_slice());
    let mut reader = hasher.finalize_xof();
    for _i in 0..n {
        let mut tmp = [0u8; 64];
        reader.read_exact(&mut tmp).unwrap();
        let ti = Scalar::from_bytes_mod_order_wide(&tmp);
        t.push(ti);
    }
    let t = t; // non-mutable anymore
    // Continue the prover's part.
    let f = (0..n).map(|i| t[pi[i]] + d[i]).collect::<Vec<_>>();
    let mut cap_z = cap_rd;
    for i in 0..n {
        cap_z = cap_z + t[pi[i]] * randomness[i];
    }
    let cap_z = cap_z; // non-mutable anymore
    // Get second challenge lambda, from verifier
    for i in 0..n {
        append_scalar(&mut buf, &f[i]);
    }
    append_scalar(&mut buf, &cap_z);
    let lambda = Scalar::hash_from_bytes::<Sha3_512>(&buf);

    // Ready to start the argument of knowledge of shuffle of known content (suffix _kc).
    let c_kc = lambda * c + cd + commit_with_precomp_rand(&f, &Scalar::from(0u64), prec_gens);
    let m_kc = (0..n).map(|i| lambda * Scalar::from(i as u64) + t[i]).collect::<Vec<_>>();
    let rho_kc = lambda * r + rd;
    let proof_shuffle_known_content = gen_shuffle_proof_known_content(&c_kc, &m_kc, pi, &rho_kc, prec_gens, &buf, rng);
    ((c, cd, cap_ed), (f, cap_z), proof_shuffle_known_content)
}

pub fn gen_shuffle_proof_known_content<R: RngCore + CryptoRng>(
    c: &GroupElt,
    m: &Vec<Scalar>,
    pi: &Vec<usize>,
    r: &Scalar,
    prec_gens: &VartimeRistrettoPrecomputation,
    ctx: &Vec<u8>,
    rng: &mut R,
) -> ProofShuffleKnownContent {
    let n = m.len();
    assert_eq!(n, pi.len());
    debug_assert!({
        let m_pi = (0..n).map(|i| m[pi[i]]).collect::<Vec<_>>();
        let com = commit_with_precomp_rand(&m_pi, r, prec_gens);
        com == *c
    });
    // Get first challenge x, from verifier
    let mut buf = ctx.clone();
    append_group_elt(&mut buf, c);
    for i in 0..n {
        append_scalar(&mut buf, &m[i]);
    }
    let x = Scalar::hash_from_bytes::<Sha3_512>(&buf);
    // Compute data for the first message of the prover
    let d = (0..n).map(|_| Scalar::random(rng)).collect::<Vec<_>>();
    let delta = {
        let mut delta = (0..n).map(|_| Scalar::random(rng)).collect::<Vec<_>>();
        delta[0] = d[0];
        delta[n - 1] = Scalar::from(0u64);
        delta
    };
    let mut a = vec![m[pi[0]] - x];
    for i in 1..n {
        let tmp = a[i - 1] * (m[pi[i]] - x);
        a.push(tmp);
    }
    let a = a; // finished construction of a
    let (cd, rd) = commit_with_precomp(&d, prec_gens, rng);
    let mut minus_delta_d = (0..n - 1).map(|i| -delta[i] * d[i + 1]).collect::<Vec<_>>();
    minus_delta_d.push(Scalar::from(0u64)); // we put a zero at the end, to get a vector of length n, in order to please the precomputation.
    let (c_delta, r_delta) = commit_with_precomp(&minus_delta_d, prec_gens, rng);
    let mut formula_for_a = (0..n - 1).map(|i| delta[i + 1] - (m[pi[i + 1]] - x) * delta[i] - a[i] * d[i + 1]).collect::<Vec<_>>();
    formula_for_a.push(Scalar::from(0u64));
    let (ca, ra) = commit_with_precomp(&formula_for_a, prec_gens, rng);
    // Compute second challenge e from verifier
    append_group_elt(&mut buf, &cd);
    append_group_elt(&mut buf, &c_delta);
    append_group_elt(&mut buf, &ca);
    let e = Scalar::hash_from_bytes::<Sha3_512>(&buf);
    // Compute response
    let f = (0..n).map(|i| e * m[pi[i]] + d[i]).collect();
    let z = e * r + rd;
    let f_delta = (0..n - 1)
        .map(|i| e * (delta[i + 1] - (m[pi[i + 1]] - x) * delta[i] - a[i] * d[i + 1]) - delta[i] * d[i + 1])
        .collect::<Vec<_>>();
    let z_delta = e * ra + r_delta;
    ((cd, c_delta, ca), (f, z, f_delta, z_delta))
}

pub fn verify_shuffle_proof(
    input_ciphertexts: &Vec<Ciphertext>,
    output_ciphertexts: &Vec<Ciphertext>,
    pk: &GroupElt,
    prec_gens: &VartimeRistrettoPrecomputation,
    ctx: &Vec<u8>,
    proof: &ProofShuffle,
) -> bool {
    let n = input_ciphertexts.len();
    assert_eq!(n, output_ciphertexts.len());
    let ((c, cd, cap_ed), (f, cap_z), proof_shuffle_known_content) = proof;
    // Recompute the challenges ti and lambda from the verifier
    let mut buf = vec![];
    prepare_buffer(&mut buf, &ctx, &input_ciphertexts, &output_ciphertexts, pk);
    append_group_elt(&mut buf, &c);
    append_group_elt(&mut buf, &cd);
    append_ciphertext(&mut buf, &cap_ed);
    let mut t = vec![];
    let mut hasher = Shake128::default();
    hasher.update(buf.as_slice());
    let mut reader = hasher.finalize_xof();
    for _i in 0..n {
        let mut tmp = [0u8; 64];
        reader.read_exact(&mut tmp).unwrap();
        let ti = Scalar::from_bytes_mod_order_wide(&tmp);
        t.push(ti);
    }
    let t = t; // non-mutable anymore
    for i in 0..n {
        append_scalar(&mut buf, &f[i]);
    }
    append_scalar(&mut buf, &cap_z);
    let lambda = Scalar::hash_from_bytes::<Sha3_512>(&buf);
    let c_kc = lambda * c + cd + commit_with_precomp_rand(&f, &Scalar::from(0u64), prec_gens);
    let m_kc = (0..n).map(|i| lambda * Scalar::from(i as u64) + t[i]).collect::<Vec<_>>();
    let check = verify_shuffle_proof_known_content(&c_kc, &m_kc, prec_gens, &buf, &proof_shuffle_known_content);
    if !check {
        return false;
    }
    let mut acc = *cap_ed;
    for i in 0..n {
        let tmp = mul_ciphertext(&output_ciphertexts[i], &f[i]);
        acc = add_ciphertexts(&acc, &tmp);
        let tmp = mul_ciphertext(&input_ciphertexts[i], &-t[i]);
        acc = add_ciphertexts(&acc, &tmp);
    }
    acc == encrypt_with_rand(pk, &GroupElt::identity(), &cap_z)
}

pub fn verify_multi_shuffle_proof(
    input_ciphertexts: &Vec<MultiCiphertext>,
    output_ciphertexts: &Vec<MultiCiphertext>,
    pk: &Vec<GroupElt>,
    prec_gens: &VartimeRistrettoPrecomputation,
    ctx: &Vec<u8>,
    proof: &ProofMultiShuffle,
) -> bool {
    let n = input_ciphertexts.len();
    assert_eq!(n, output_ciphertexts.len());
    let ((c, cd, cap_ed), (f, cap_z), proof_shuffle_known_content) = proof;
    // Recompute the challenges ti and lambda from the verifier
    let mut buf = vec![];
    multi_prepare_buffer(&mut buf, &ctx, &input_ciphertexts, &output_ciphertexts, pk);
    append_group_elt(&mut buf, &c);
    append_group_elt(&mut buf, &cd);
    append_multi_ciphertext(&mut buf, &cap_ed);
    let mut t = vec![];
    let mut hasher = Shake128::default();
    hasher.update(buf.as_slice());
    let mut reader = hasher.finalize_xof();
    for _i in 0..n {
        let mut tmp = [0u8; 64];
        reader.read_exact(&mut tmp).unwrap();
        let ti = Scalar::from_bytes_mod_order_wide(&tmp);
        t.push(ti);
    }
    let t = t; // non-mutable anymore
    for i in 0..n {
        append_scalar(&mut buf, &f[i]);
    }
    append_scalar(&mut buf, &cap_z);
    let lambda = Scalar::hash_from_bytes::<Sha3_512>(&buf);
    let c_kc = lambda * c + cd + commit_with_precomp_rand(&f, &Scalar::from(0u64), prec_gens);
    let m_kc = (0..n).map(|i| lambda * Scalar::from(i as u64) + t[i]).collect::<Vec<_>>();
    let check = verify_shuffle_proof_known_content(&c_kc, &m_kc, prec_gens, &buf, &proof_shuffle_known_content);
    if !check {
        return false;
    }
    let mut acc = cap_ed.clone();
    for i in 0..n {
        let tmp = mul_multi_ciphertext(&output_ciphertexts[i], &f[i]);
        acc = add_multi_ciphertexts(&acc, &tmp);
        let tmp = mul_multi_ciphertext(&input_ciphertexts[i], &-t[i]);
        acc = add_multi_ciphertexts(&acc, &tmp);
    }
    acc == multi_encrypt_with_rand(pk, &vec![GroupElt::identity(); pk.len()], &cap_z)
}

pub fn verify_dble_shuffle_proof(
    input_ciphertexts1: &Vec<Ciphertext>,
    output_ciphertexts1: &Vec<Ciphertext>,
    input_ciphertexts2: &Vec<Ciphertext>,
    output_ciphertexts2: &Vec<Ciphertext>,
    pk1: &GroupElt,
    pk2: &GroupElt,
    prec_gens: &VartimeRistrettoPrecomputation,
    ctx: &Vec<u8>,
    proof: &ProofDbleShuffle,
) -> bool {
    let n = input_ciphertexts1.len();
    assert_eq!(n, output_ciphertexts1.len());
    assert_eq!(n, input_ciphertexts2.len());
    assert_eq!(n, output_ciphertexts2.len());
    let ((c, cd, cap_ed1, cap_ed2), (f, cap_z1, cap_z2), proof_shuffle_known_content) = proof;
    // Recompute the challenges ti and lambda from the verifier
    let mut buf = vec![];
    prepare_buffer(&mut buf, &ctx, &input_ciphertexts1, &output_ciphertexts1, pk1);
    prepare_buffer(&mut buf, &ctx, &input_ciphertexts2, &output_ciphertexts2, pk2);
    append_group_elt(&mut buf, &c);
    append_group_elt(&mut buf, &cd);
    append_ciphertext(&mut buf, &cap_ed1);
    append_ciphertext(&mut buf, &cap_ed2);
    let mut t = vec![];
    let mut hasher = Shake128::default();
    hasher.update(buf.as_slice());
    let mut reader = hasher.finalize_xof();
    for _i in 0..n {
        let mut tmp = [0u8; 64];
        reader.read_exact(&mut tmp).unwrap();
        let ti = Scalar::from_bytes_mod_order_wide(&tmp);
        t.push(ti);
    }
    let t = t; // non-mutable anymore
    for i in 0..n {
        append_scalar(&mut buf, &f[i]);
    }
    append_scalar(&mut buf, &cap_z1);
    append_scalar(&mut buf, &cap_z2);
    let lambda = Scalar::hash_from_bytes::<Sha3_512>(&buf);
    let c_kc = lambda * c + cd + commit_with_precomp_rand(&f, &Scalar::from(0u64), prec_gens);
    let m_kc = (0..n).map(|i| lambda * Scalar::from(i as u64) + t[i]).collect::<Vec<_>>();
    let check = verify_shuffle_proof_known_content(&c_kc, &m_kc, prec_gens, &buf, &proof_shuffle_known_content);
    if !check {
        return false;
    }
    let mut acc = *cap_ed1;
    for i in 0..n {
        let tmp = mul_ciphertext(&output_ciphertexts1[i], &f[i]);
        acc = add_ciphertexts(&acc, &tmp);
        let tmp = mul_ciphertext(&input_ciphertexts1[i], &-t[i]);
        acc = add_ciphertexts(&acc, &tmp);
    }
    let check1 = acc == encrypt_with_rand(pk1, &GroupElt::identity(), &cap_z1);
    let mut acc = *cap_ed2;
    for i in 0..n {
        let tmp = mul_ciphertext(&output_ciphertexts2[i], &f[i]);
        acc = add_ciphertexts(&acc, &tmp);
        let tmp = mul_ciphertext(&input_ciphertexts2[i], &-t[i]);
        acc = add_ciphertexts(&acc, &tmp);
    }
    let check2 = acc == encrypt_with_rand(pk2, &GroupElt::identity(), &cap_z2);
    check1 && check2
}

pub fn verify_plain_multi_shuffle_proof(
    input_ciphertexts: &Vec<Vec<Ciphertext>>,
    output_ciphertexts: &Vec<Vec<Ciphertext>>,
    pk: &GroupElt,
    prec_gens: &VartimeRistrettoPrecomputation,
    ctx: &Vec<u8>,
    proof: &ProofPlainMultiShuffle,
) -> bool {
    let n_b = input_ciphertexts.len();
    assert_eq!(n_b, output_ciphertexts.len());
    let n_c = input_ciphertexts[0].len();
    input_ciphertexts.iter().for_each(|x| assert_eq!(x.len(), n_c));
    output_ciphertexts.iter().for_each(|x| assert_eq!(x.len(), n_c));
    let ((c, cd, v_cap_ed), (f, v_cap_z), proof_shuffle_known_content) = proof;

    // Recompute the challenges ti and lambda from the verifier
    let mut buf = vec![];
    plain_multi_prepare_buffer(&mut buf, &ctx, &input_ciphertexts, &output_ciphertexts, pk);
    append_group_elt(&mut buf, &c);
    append_group_elt(&mut buf, &cd);
    for j in 0..n_c {
        append_ciphertext(&mut buf, &v_cap_ed[j]);
    }
    let mut t = vec![];
    let mut hasher = Shake128::default();
    hasher.update(buf.as_slice());
    let mut reader = hasher.finalize_xof();
    for _i in 0..n_b {
        let mut tmp = [0u8; 64];
        reader.read_exact(&mut tmp).unwrap();
        let ti = Scalar::from_bytes_mod_order_wide(&tmp);
        t.push(ti);
    }
    let t = t; // non-mutable anymore
    for i in 0..n_b {
        append_scalar(&mut buf, &f[i]);
    }
    for j in 0..n_c {
        append_scalar(&mut buf, &v_cap_z[j]);
    }
    let lambda = Scalar::hash_from_bytes::<Sha3_512>(&buf);
    let c_kc = lambda * c + cd + commit_with_precomp_rand(&f, &Scalar::from(0u64), prec_gens);
    let m_kc = (0..n_b).map(|i| lambda * Scalar::from(i as u64) + t[i]).collect::<Vec<_>>();
    let check = verify_shuffle_proof_known_content(&c_kc, &m_kc, prec_gens, &buf, &proof_shuffle_known_content);
    if !check {
        return false;
    }
    for j in 0..n_c {
        let mut acc = v_cap_ed[j];
        for i in 0..n_b {
            let tmp = mul_ciphertext(&output_ciphertexts[i][j], &f[i]);
            acc = add_ciphertexts(&acc, &tmp);
            let tmp = mul_ciphertext(&input_ciphertexts[i][j], &-t[i]);
            acc = add_ciphertexts(&acc, &tmp);
        }
        if !(acc == encrypt_with_rand(pk, &GroupElt::identity(), &v_cap_z[j])) {
            return false;
        }
    }
    true
}

pub fn verify_dble_shuffle_exp_proof(
    input_ciphertexts1: &Vec<Ciphertext>,
    output_ciphertexts1: &Vec<Ciphertext>,
    input_ciphertexts2: &Vec<Ciphertext>,
    output_ciphertexts2: &Vec<Ciphertext>,
    pk1: &GroupElt,
    pk2: &GroupElt,
    cap_x: &GroupElt,
    prec_gens: &VartimeRistrettoPrecomputation,
    gens: &Vec<GroupElt>,
    ctx: &Vec<u8>,
    proof: &ProofDbleShuffleExp,
) -> bool {
    let n = input_ciphertexts1.len();
    assert_eq!(n, output_ciphertexts1.len());
    assert_eq!(n, input_ciphertexts2.len());
    assert_eq!(n, output_ciphertexts2.len());
    let ((c, cd, cap_ed1, cap_ud, cap_vd, cap_d, cap_c1u, cap_c2u, cap_c1v, cap_c2v), (fi, cap_z1, cap_z2, cap_u, cap_v), proof_shuffle_known_content, (f, f_u, f_v, z_u, z_v)) = proof;

    // Recompute the challenges ti and lambda from the verifier
    let mut buf = vec![];
    prepare_buffer(&mut buf, &ctx, &input_ciphertexts1, &output_ciphertexts1, pk1);
    prepare_buffer(&mut buf, &ctx, &input_ciphertexts2, &output_ciphertexts2, pk2);
    append_group_elt(&mut buf, cap_x);
    append_group_elt(&mut buf, &c);
    append_group_elt(&mut buf, &cd);
    append_ciphertext(&mut buf, &cap_ed1);
    append_group_elt(&mut buf, &cap_ud);
    append_group_elt(&mut buf, &cap_vd);
    append_group_elt(&mut buf, &cap_d);
    append_group_elt(&mut buf, &cap_c1u);
    append_group_elt(&mut buf, &cap_c2u);
    append_group_elt(&mut buf, &cap_c1v);
    append_group_elt(&mut buf, &cap_c2v);
    let mut t = vec![];
    let mut hasher = Shake128::default();
    hasher.update(buf.as_slice());
    let mut reader = hasher.finalize_xof();
    for _i in 0..n {
        let mut tmp = [0u8; 64];
        reader.read_exact(&mut tmp).unwrap();
        let ti = Scalar::from_bytes_mod_order_wide(&tmp);
        t.push(ti);
    }
    let t = t; // non-mutable anymore

    for i in 0..n {
        append_scalar(&mut buf, &fi[i]);
    }
    append_scalar(&mut buf, &cap_z1);
    append_scalar(&mut buf, &cap_z2);
    append_group_elt(&mut buf, &cap_u);
    append_group_elt(&mut buf, &cap_v);
    let lambda = Scalar::hash_from_bytes::<Sha3_512>(&buf);
    append_scalar(&mut buf, &lambda);
    let e = Scalar::hash_from_bytes::<Sha3_512>(&buf);
    let c_kc = lambda * c + cd + commit_with_precomp_rand(&fi, &Scalar::from(0u64), prec_gens);
    let m_kc = (0..n).map(|i| lambda * Scalar::from(i as u64) + t[i]).collect::<Vec<_>>();
    let check = verify_shuffle_proof_known_content(&c_kc, &m_kc, prec_gens, &buf, &proof_shuffle_known_content);
    if !check {
        return false;
    }
    let mut acc = *cap_ed1;
    for i in 0..n {
        let tmp = mul_ciphertext(&output_ciphertexts1[i], &fi[i]);
        acc = add_ciphertexts(&acc, &tmp);
        let tmp = mul_ciphertext(&input_ciphertexts1[i], &-t[i]);
        acc = add_ciphertexts(&acc, &tmp);
    }
    let check = acc == encrypt_with_rand(pk1, &GroupElt::identity(), &cap_z1);
    if !check {
        return false;
    }
    // Now, we do the checks for the second list of ciphertexts.
    let mut acc: Ciphertext = (cap_u.clone(), cap_v.clone());
    for i in 0..n {
        let tmp = mul_ciphertext(&input_ciphertexts2[i], &(-f * t[i]));
        acc = add_ciphertexts(&acc, &tmp);
        let tmp = mul_ciphertext(&output_ciphertexts2[i], &(e * fi[i]));
        acc = add_ciphertexts(&acc, &tmp);
    }
    let tmp = mul_ciphertext(&(cap_ud.clone(), cap_vd.clone()), &e);
    acc = add_ciphertexts(&acc, &tmp);
    let check1 = acc.0 == &(e * cap_z2 + f_u) * RISTRETTO_BASEPOINT_TABLE;
    let check2 = acc.1 == &(e * cap_z2) * pk2 + f_v * RISTRETTO_BASEPOINT_TABLE;
    if !(check1 && check2) {
        return false;
    }
    if !(e * cap_x + cap_d == f * RISTRETTO_BASEPOINT_TABLE) {
        return false;
    }
    let com_u = commit_with_rand(&vec![*f_u], gens, &z_u);
    if !(com_u == cap_c1u * e + cap_c2u) {
        return false;
    }
    let com_v = commit_with_rand(&vec![*f_v], gens, &z_v);
    if !(com_v == cap_c1v * e + cap_c2v) {
        return false;
    }
    true
}

pub fn verify_shuffle_proof_known_content(c: &GroupElt, m: &Vec<Scalar>, prec_gens: &VartimeRistrettoPrecomputation, ctx: &Vec<u8>, proof: &ProofShuffleKnownContent) -> bool {
    let n = m.len();
    // Recompute challenges x and e from the verifier
    let mut buf = ctx.clone();
    append_group_elt(&mut buf, c);
    for i in 0..n {
        append_scalar(&mut buf, &m[i]);
    }
    let x = Scalar::hash_from_bytes::<Sha3_512>(&buf);
    let ((cd, c_delta, ca), (f, z, f_delta, z_delta)) = proof;
    append_group_elt(&mut buf, &cd);
    append_group_elt(&mut buf, &c_delta);
    append_group_elt(&mut buf, &ca);
    let e = Scalar::hash_from_bytes::<Sha3_512>(&buf);
    // Check conditions.
    let com = commit_with_precomp_rand(&f, &z, prec_gens);
    let check = e * c + cd == com;
    if !check {
        println!("Failed to verify shuffle proof, first condition.");
        return false;
    }
    let mut ff_delta = f_delta.clone();
    ff_delta.push(Scalar::from(0u64));
    let com = commit_with_precomp_rand(&ff_delta, &z_delta, prec_gens);
    let check = e * ca + c_delta == com;
    if !check {
        println!("Failed to verify shuffle proof, second condition.");
        return false;
    }
    let mut cap_f = vec![f[0] - e * x];
    let inv_e = e.invert();
    for i in 1..n {
        let tmp = cap_f[i - 1] * (f[i] - e * x) + f_delta[i - 1];
        cap_f.push(tmp * inv_e);
    }
    let cap_f = cap_f;
    let mut acc = e;
    for i in 0..n {
        acc = acc * (m[i] - x);
    }
    let check = acc == cap_f[n - 1];
    if !check {
        println!("Failed to verify shuffle proof, second condition.");
    }
    check
}

#[cfg(test)]
mod tests {
    use crate::elgamal::{Ciphertext, MultiCiphertext, encrypt, keygen, multi_encrypt};
    use crate::groth05::{
        dble_shuffle, dble_shuffle_exp, gen_dble_shuffle_exp_proof, gen_dble_shuffle_proof, gen_multi_shuffle_proof, gen_plain_multi_shuffle_proof, gen_shuffle_proof, multi_shuffle,
        plain_multi_shuffle, random_permutation, shuffle, verify_dble_shuffle_exp_proof, verify_dble_shuffle_proof, verify_multi_shuffle_proof, verify_plain_multi_shuffle_proof, verify_shuffle_proof,
    };
    use crate::pedersen::{get_indep_generators, precomp_commit};
    use crate::types::GroupElt;
    use curve25519_dalek::Scalar;
    use curve25519_dalek::constants::RISTRETTO_BASEPOINT_TABLE;
    use rand::thread_rng;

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
        let mut rng = thread_rng();
        let (pk, sk) = keygen(&mut rng);
        let n = 10;
        let plaintexts = (0..n).map(|_| GroupElt::random(&mut rng)).collect::<Vec<_>>();
        let input_ciphertexts: Vec<Ciphertext> = plaintexts
            .iter()
            .map(|&plaintext| {
                let (c, _r) = crate::elgamal::encrypt(&pk, &plaintext, &mut rng);
                c
            })
            .collect();
        let (output_ciphertexts, _randomness, pi) = shuffle(&input_ciphertexts, &pk, &mut rng);
        let out_plaintexts: Vec<GroupElt> = output_ciphertexts.iter().map(|&c| crate::elgamal::decrypt(&sk, &c)).collect();
        for i in 0..n {
            assert_eq!(plaintexts[pi[i]], out_plaintexts[i]);
        }
    }
    #[test]
    fn test_prove_verify_shuffle() {
        let mut rng = thread_rng();
        let (pk, _sk) = keygen(&mut rng);
        let n = 10;
        let ctx = "Test Groth05 shuffle proof".as_bytes().to_vec();
        let gens = get_indep_generators(n, &ctx);
        let prec_gens = precomp_commit(&gens);
        let plaintexts: Vec<GroupElt> = (0..n).map(|_| GroupElt::random(&mut rng)).collect();
        let input_ciphertexts: Vec<Ciphertext> = plaintexts
            .iter()
            .map(|&plaintext| {
                let (c, _r) = crate::elgamal::encrypt(&pk, &plaintext, &mut rng);
                c
            })
            .collect();
        let (output_ciphertexts, randomness, pi) = shuffle(&input_ciphertexts, &pk, &mut rng);
        let proof = gen_shuffle_proof(&input_ciphertexts, &output_ciphertexts, &pk, &prec_gens, &pi, &randomness, &ctx, &mut rng);
        assert!(verify_shuffle_proof(&input_ciphertexts, &output_ciphertexts, &pk, &prec_gens, &ctx, &proof));
    }
    #[test]
    fn test_prove_verify_dble_shuffle() {
        let mut rng = thread_rng();
        let (pk1, _sk1) = keygen(&mut rng);
        let (pk2, _sk2) = keygen(&mut rng);
        let n = 10;
        let ctx = "Test Groth05 dble shuffle proof".as_bytes().to_vec();
        let gens = get_indep_generators(n, &ctx);
        let prec_gens = precomp_commit(&gens);
        let plaintexts1: Vec<GroupElt> = (0..n).map(|_| GroupElt::random(&mut rng)).collect();
        let input_ciphertexts1: Vec<Ciphertext> = plaintexts1
            .iter()
            .map(|&plaintext| {
                let (c, _r) = crate::elgamal::encrypt(&pk1, &plaintext, &mut rng);
                c
            })
            .collect();
        let plaintexts2: Vec<GroupElt> = (0..n).map(|_| GroupElt::random(&mut rng)).collect();
        let input_ciphertexts2: Vec<Ciphertext> = plaintexts2
            .iter()
            .map(|&plaintext| {
                let (c, _r) = crate::elgamal::encrypt(&pk2, &plaintext, &mut rng);
                c
            })
            .collect();
        let (output_ciphertexts1, randomness1, output_ciphertexts2, randomness2, pi) = dble_shuffle(&input_ciphertexts1, &input_ciphertexts2, &pk1, &pk2, &mut rng);
        let proof = gen_dble_shuffle_proof(
            &input_ciphertexts1,
            &randomness1,
            &output_ciphertexts1,
            &input_ciphertexts2,
            &randomness2,
            &output_ciphertexts2,
            &pk1,
            &pk2,
            &prec_gens,
            &pi,
            &ctx,
            &mut rng,
        );
        assert!(verify_dble_shuffle_proof(
            &input_ciphertexts1,
            &output_ciphertexts1,
            &input_ciphertexts2,
            &output_ciphertexts2,
            &pk1,
            &pk2,
            &prec_gens,
            &ctx,
            &proof
        ));
    }
    #[test]
    fn test_prove_verify_dble_shuffle_exp() {
        let mut rng = thread_rng();
        let (pk1, _sk1) = keygen(&mut rng);
        let (pk2, _sk2) = keygen(&mut rng);
        let x = Scalar::random(&mut rng);
        let cap_x = &x * RISTRETTO_BASEPOINT_TABLE;
        let n = 10;
        let ctx = "Test Groth05 dble shuffle exp proof".as_bytes().to_vec();
        let gens = get_indep_generators(n, &ctx);
        let prec_gens = precomp_commit(&gens);
        let plaintexts1: Vec<GroupElt> = (0..n).map(|_| GroupElt::random(&mut rng)).collect();
        let input_ciphertexts1: Vec<Ciphertext> = plaintexts1
            .iter()
            .map(|&plaintext| {
                let (c, _r) = crate::elgamal::encrypt(&pk1, &plaintext, &mut rng);
                c
            })
            .collect();
        let plaintexts2: Vec<GroupElt> = (0..n).map(|_| GroupElt::random(&mut rng)).collect();
        let input_ciphertexts2: Vec<Ciphertext> = plaintexts2
            .iter()
            .map(|&plaintext| {
                let (c, _r) = crate::elgamal::encrypt(&pk2, &plaintext, &mut rng);
                c
            })
            .collect();
        let (output_ciphertexts1, randomness1, output_ciphertexts2, randomness2, pi) = dble_shuffle_exp(&input_ciphertexts1, &input_ciphertexts2, &pk1, &pk2, &x, &mut rng);
        let proof = gen_dble_shuffle_exp_proof(
            &input_ciphertexts1,
            &randomness1,
            &output_ciphertexts1,
            &input_ciphertexts2,
            &randomness2,
            &output_ciphertexts2,
            &pk1,
            &pk2,
            &x,
            &cap_x,
            &prec_gens,
            &gens,
            &pi,
            &ctx,
            &mut rng,
        );
        assert!(verify_dble_shuffle_exp_proof(
            &input_ciphertexts1,
            &output_ciphertexts1,
            &input_ciphertexts2,
            &output_ciphertexts2,
            &pk1,
            &pk2,
            &cap_x,
            &prec_gens,
            &gens,
            &ctx,
            &proof
        ));
    }
    #[test]
    fn test_prove_verify_plain_multi_shuffle() {
        let mut rng = thread_rng();
        let (pk, _sk) = keygen(&mut rng);
        let n = 10;
        let k = 5;
        let ctx = "Test Groth05 shuffle proof".as_bytes().to_vec();
        let gens = get_indep_generators(n, &ctx);
        let prec_gens = precomp_commit(&gens);
        let plaintexts = (0..n).map(|_| (0..k).map(|_| GroupElt::random(&mut rng)).collect::<Vec<_>>()).collect::<Vec<_>>();
        let input_ciphertexts: Vec<Vec<Ciphertext>> = plaintexts
            .iter()
            .map(|plaintext| {
                plaintext
                    .iter()
                    .map(|&ptext| {
                        let (c, _r) = encrypt(&pk, &ptext, &mut rng);
                        c
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        let (output_ciphertexts, randomness, pi) = plain_multi_shuffle(&input_ciphertexts, &pk, &mut rng);
        let proof = gen_plain_multi_shuffle_proof(&input_ciphertexts, &randomness, &output_ciphertexts, &pk, &prec_gens, &pi, &ctx, &mut rng);
        assert!(verify_plain_multi_shuffle_proof(&input_ciphertexts, &output_ciphertexts, &pk, &prec_gens, &ctx, &proof));
    }

    #[test]
    fn test_prove_verify_multi_shuffle() {
        let mut rng = thread_rng();
        let k = 5;
        let pk = (0..k)
            .map(|_| {
                let (pk, _sk) = keygen(&mut rng);
                pk
            })
            .collect::<Vec<_>>();
        let n = 10;
        let ctx = "Test Groth05 shuffle proof".as_bytes().to_vec();
        let gens = get_indep_generators(n, &ctx);
        let prec_gens = precomp_commit(&gens);
        let plaintexts = (0..n).map(|_| (0..k).map(|_| GroupElt::random(&mut rng)).collect::<Vec<_>>()).collect::<Vec<_>>();
        let input_ciphertexts: Vec<MultiCiphertext> = plaintexts
            .iter()
            .map(|plaintext| {
                let (c, _r) = multi_encrypt(&pk, &plaintext, &mut rng);
                c
            })
            .collect();
        let (output_ciphertexts, randomness, pi) = multi_shuffle(&input_ciphertexts, &pk, &mut rng);
        let proof = gen_multi_shuffle_proof(&input_ciphertexts, &output_ciphertexts, &pk, &prec_gens, &pi, &randomness, &ctx, &mut rng);
        assert!(verify_multi_shuffle_proof(&input_ciphertexts, &output_ciphertexts, &pk, &prec_gens, &ctx, &proof));
    }
}
