use crate::foundation::group::Group;

/// Horner's method for polynomial evaluation.
///
/// Assumes polynomial is non-empty.
/// Assumes polynomial to be ordered from highest degree to lowest degree.
pub fn polynomial_evaluation<G: Group>(polynomial: &[G::Scalar], x: &G::Scalar) -> G::Scalar {
    assert!(!polynomial.is_empty(), "polynomial must not be empty");

    let t = polynomial.len();
    let mut res = polynomial[t - 1].clone();
    for i in (0..(t - 1)).rev() {
        res = res * &x + &polynomial[i];
    }
    res
}

/// Lagrange coefficients.
///
/// Assumes abscissae are non-zero and pairwise distinct.
pub fn lagrange_coefficients<G: Group>(abscissae: &[G::Scalar]) -> Vec<G::Scalar> {
    let zero = G::Scalar::from(0);
    let one = G::Scalar::from(1);
    let n = abscissae.len();

    assert!(abscissae.iter().all(|x| *x != zero), "abscissae must be non-zero");

    (0..n)
        .map(|i| {
            let mut denom = one;
            let mut num = one;
            for j in 0..n {
                if i == j {
                    continue;
                }
                assert_ne!(abscissae[i], abscissae[j], "abscissae must be pairwise distinct");

                denom = denom * &(abscissae[j] - &abscissae[i]);
                num = num * &abscissae[j];
            }
            denom = G::scalar_inverse(&denom).unwrap();
            num * &denom
        }).collect::<Vec<_>>()
}



#[cfg(test)]
mod tests {
    use super::{polynomial_evaluation, lagrange_coefficients};
    use crate::foundation::group::Group;
    use crate::foundation::group::ristretto::RistrettoGroup;

    type G = RistrettoGroup;
    type Scalar = <G as Group>::Scalar;

    /// Straightforward evaluation used as a reference.
    fn naive_polynomial_evaluation(pol: &[Scalar], x: &Scalar) -> Scalar {
        let mut result = Scalar::from(0);
        let mut power = Scalar::from(1);

        for coefficient in pol {
            result = result + &(*coefficient * &power);
            power = power * x;
        }

        result
    }

    #[test]
    fn horner_matches_naive_evaluation() {
        let mut rng = rand::thread_rng();
        for len in 1..3 {
            let polynomial = (0..len).map(|_| G::scalar_random(&mut rng)).collect::<Vec<_>>();
            let x = G::scalar_random(&mut rng);
            assert_eq!(polynomial_evaluation::<G>(&polynomial, &x), naive_polynomial_evaluation(&polynomial, &x));
        }
    }

    #[test]
    fn horner_sanity_tests() {
        let zero = Scalar::from(0);
        let one = Scalar::from(1);

        // constant polynomial
        assert_eq!(polynomial_evaluation::<G>(&[one], &one), one);
        assert_eq!(polynomial_evaluation::<G>(&[one], &zero), one);
    }

    #[test]
    #[should_panic(expected = "not be empty")]
    fn horner_rejects_empty_polynomial() {
        let zero = Scalar::from(0);

        polynomial_evaluation::<G>(&[], &zero);
    }

    #[test]
    fn lagrange_recovers_f0() {
        let zero = Scalar::from(0);
        let one = Scalar::from(1);

        // assume f(x) = 1 + 3x, of degree 1, hence 2 out 3 will recover f(0) = 1
        let evaluations = vec![4, 7, 10]; // f(x) evaluated at 1, 2, 3

        // all valid combinations of our contributing trustees
        let combinations: Vec<Vec<usize>> = vec![vec![1, 2], vec![2, 3], vec![1, 3], vec![1, 2, 3]];
        for combination in combinations {
            // get lagrange coefficients
            let abscissae = combination.iter().map(|&i| Scalar::from(i as u64)).collect::<Vec<_>>();
            let coefficients = lagrange_coefficients::<G>(&abscissae);

            // use coefficients on secrets (index of secret = combination index - 1)
            let recovered = combination
                .iter()
                .zip(&coefficients)
                .fold(zero, |acc, (&i, lambda)| acc + &(Scalar::from(evaluations[i - 1]) * lambda));

            // the result should sum to 1
            assert_eq!(coefficients.iter().fold(zero, |acc, c| acc + c), one);

            // this should recover f(0) = 1
            assert_eq!(recovered, one);
        }
    }

    #[test]
    fn lagrange_sanity_tests() {
        let one = Scalar::from(1);

        assert!(lagrange_coefficients::<G>(&[]).is_empty()); // no points gives empty output
        assert_eq!(lagrange_coefficients::<G>(&[one]), vec![one]); // single point gives 1
    }

    #[test]
    #[should_panic(expected = "non-zero")]
    fn lagrange_rejects_zero_abscissa() {
        let zero = Scalar::from(0);
        let one = Scalar::from(1);

        lagrange_coefficients::<G>(&[one, zero]);
    }

    #[test]
    #[should_panic(expected = "pairwise distinct")]
    fn lagrange_rejects_duplicate_abscissae() {
        let one = Scalar::from(1);

        lagrange_coefficients::<G>(&[one, one]);
    }
}
