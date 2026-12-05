//! Definition of linear combinations.

use core::ops::{Add, Mul, Neg, Sub};
use decaf448::scalar::Scalar;

/// Represents a variable in a constraint system.
///
/// A variable is only a name: the kind of wire and its index.  The value
/// behind it is known to the prover's constraint system alone.
#[derive(Copy, Clone, Debug, PartialEq)]
pub enum Variable {
    /// An external input, which the constraint system knows by its
    /// Pedersen commitment.  The index counts the commitments in the
    /// order in which they were made.
    Committed(usize),
    /// The left input of the multiplication gate with the given index.
    MultiplierLeft(usize),
    /// The right input of the multiplication gate with the given index.
    MultiplierRight(usize),
    /// The output of the multiplication gate with the given index.
    MultiplierOutput(usize),
    /// The constant 1.  Its coefficient in a linear combination is the
    /// constant term.
    One(),
}

impl From<Variable> for LinearCombination {
    fn from(v: Variable) -> LinearCombination {
        LinearCombination {
            terms: vec![(v, Scalar::ONE)],
        }
    }
}

impl<S: Into<Scalar>> From<S> for LinearCombination {
    fn from(s: S) -> LinearCombination {
        LinearCombination {
            terms: vec![(Variable::One(), s.into())],
        }
    }
}

// Arithmetic on variables gives linear combinations.

impl Neg for Variable {
    type Output = LinearCombination;

    fn neg(self) -> Self::Output {
        -LinearCombination::from(self)
    }
}

impl<L: Into<LinearCombination>> Add<L> for Variable {
    type Output = LinearCombination;

    fn add(self, other: L) -> Self::Output {
        LinearCombination::from(self) + other.into()
    }
}

impl<L: Into<LinearCombination>> Sub<L> for Variable {
    type Output = LinearCombination;

    fn sub(self, other: L) -> Self::Output {
        LinearCombination::from(self) - other.into()
    }
}

impl<S: Into<Scalar>> Mul<S> for Variable {
    type Output = LinearCombination;

    fn mul(self, other: S) -> Self::Output {
        LinearCombination {
            terms: vec![(self, other.into())],
        }
    }
}

// Arithmetic with a scalar on the left and a variable on the right gives
// linear combinations too.

impl Add<Variable> for Scalar {
    type Output = LinearCombination;

    fn add(self, other: Variable) -> Self::Output {
        LinearCombination {
            terms: vec![(Variable::One(), self), (other, Scalar::ONE)],
        }
    }
}

impl Sub<Variable> for Scalar {
    type Output = LinearCombination;

    fn sub(self, other: Variable) -> Self::Output {
        LinearCombination {
            terms: vec![(Variable::One(), self), (other, -Scalar::ONE)],
        }
    }
}

impl Mul<Variable> for Scalar {
    type Output = LinearCombination;

    fn mul(self, other: Variable) -> Self::Output {
        LinearCombination {
            terms: vec![(other, self)],
        }
    }
}

/// Represents a linear combination of
/// [`Variables`](crate::r1cs::Variable).  Each term is represented by a
/// `(Variable, Scalar)` pair.
///
/// The terms are kept as they are given.  A variable may occur in several
/// of them, and a term may have the coefficient zero: nothing is merged
/// or dropped.  Two linear combinations are therefore equal as Rust values
/// only if they list the same terms in the same order.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LinearCombination {
    pub(super) terms: Vec<(Variable, Scalar)>,
}

impl FromIterator<(Variable, Scalar)> for LinearCombination {
    fn from_iter<T>(iter: T) -> Self
    where
        T: IntoIterator<Item = (Variable, Scalar)>,
    {
        LinearCombination {
            terms: iter.into_iter().collect(),
        }
    }
}

impl<'a> FromIterator<&'a (Variable, Scalar)> for LinearCombination {
    fn from_iter<T>(iter: T) -> Self
    where
        T: IntoIterator<Item = &'a (Variable, Scalar)>,
    {
        LinearCombination {
            terms: iter.into_iter().cloned().collect(),
        }
    }
}

// Arithmetic on linear combinations.

impl<L: Into<LinearCombination>> Add<L> for LinearCombination {
    type Output = Self;

    fn add(mut self, rhs: L) -> Self::Output {
        self.terms.extend(rhs.into().terms);
        self
    }
}

impl<L: Into<LinearCombination>> Sub<L> for LinearCombination {
    type Output = Self;

    fn sub(mut self, rhs: L) -> Self::Output {
        self.terms.extend(
            rhs.into()
                .terms
                .into_iter()
                .map(|(var, coeff)| (var, -coeff)),
        );
        self
    }
}

impl Mul<LinearCombination> for Scalar {
    type Output = LinearCombination;

    fn mul(self, other: LinearCombination) -> Self::Output {
        let out_terms = other
            .terms
            .into_iter()
            .map(|(var, scalar)| (var, scalar * self))
            .collect();
        LinearCombination { terms: out_terms }
    }
}

impl Neg for LinearCombination {
    type Output = Self;

    fn neg(mut self) -> Self::Output {
        for (_, s) in self.terms.iter_mut() {
            *s = -*s
        }
        self
    }
}

impl<S: Into<Scalar>> Mul<S> for LinearCombination {
    type Output = Self;

    fn mul(mut self, other: S) -> Self::Output {
        let other = other.into();
        for (_, s) in self.terms.iter_mut() {
            *s *= other
        }
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use rand::thread_rng;

    const L: Variable = Variable::MultiplierLeft(0);
    const R: Variable = Variable::MultiplierRight(1);
    const O: Variable = Variable::MultiplierOutput(2);
    const V: Variable = Variable::Committed(3);
    const ONE: Variable = Variable::One();

    fn s(x: u64) -> Scalar {
        Scalar::from(x)
    }

    /// The value of a linear combination under a fixed assignment that
    /// gives every variable of the tests a different value.
    fn eval(lc: &LinearCombination) -> Scalar {
        lc.terms
            .iter()
            .map(|(var, coeff)| {
                coeff
                    * match var {
                        Variable::MultiplierLeft(i) => s(1_000 + *i as u64),
                        Variable::MultiplierRight(i) => s(2_000 + *i as u64),
                        Variable::MultiplierOutput(i) => s(3_000 + *i as u64),
                        Variable::Committed(i) => s(4_000 + *i as u64),
                        Variable::One() => Scalar::ONE,
                    }
            })
            .sum()
    }

    fn value_of(var: Variable) -> Scalar {
        eval(&LinearCombination::from(var))
    }

    #[test]
    fn a_variable_is_itself_with_the_coefficient_one() {
        for var in [L, R, O, V, ONE] {
            assert_eq!(LinearCombination::from(var).terms, [(var, Scalar::ONE)]);
        }
        assert_eq!(value_of(L), s(1_000));
        assert_eq!(value_of(R), s(2_001));
        assert_eq!(value_of(O), s(3_002));
        assert_eq!(value_of(V), s(4_003));
        assert_eq!(value_of(ONE), s(1));
    }

    #[test]
    fn a_scalar_is_a_constant_term() {
        let x = Scalar::random(&mut thread_rng());
        assert_eq!(LinearCombination::from(x).terms, [(ONE, x)]);
        // Anything that converts to a scalar is taken.
        assert_eq!(LinearCombination::from(7u8).terms, [(ONE, s(7))]);
        assert_eq!(LinearCombination::from(7u16).terms, [(ONE, s(7))]);
        assert_eq!(LinearCombination::from(7u32).terms, [(ONE, s(7))]);
        assert_eq!(LinearCombination::from(7u64).terms, [(ONE, s(7))]);
        assert_eq!(LinearCombination::from(7u128).terms, [(ONE, s(7))]);
    }

    #[test]
    fn the_default_is_empty_and_evaluates_to_zero() {
        let lc = LinearCombination::default();
        assert!(lc.terms.is_empty());
        assert_eq!(eval(&lc), Scalar::ZERO);
    }

    #[test]
    fn arithmetic_on_variables() {
        assert_eq!((-L).terms, [(L, -Scalar::ONE)]);

        assert_eq!((L + R).terms, [(L, s(1)), (R, s(1))]);
        assert_eq!((L + 5u64).terms, [(L, s(1)), (ONE, s(5))]);
        assert_eq!((L + s(5)).terms, [(L, s(1)), (ONE, s(5))]);
        assert_eq!((L + (R + O)).terms, [(L, s(1)), (R, s(1)), (O, s(1))]);

        assert_eq!((L - R).terms, [(L, s(1)), (R, -s(1))]);
        assert_eq!((L - 5u64).terms, [(L, s(1)), (ONE, -s(5))]);
        assert_eq!((L - s(5)).terms, [(L, s(1)), (ONE, -s(5))]);
        assert_eq!((L - (R - O)).terms, [(L, s(1)), (R, -s(1)), (O, s(1))]);

        assert_eq!((L * 5u64).terms, [(L, s(5))]);
        assert_eq!((L * s(5)).terms, [(L, s(5))]);
    }

    #[test]
    fn arithmetic_with_a_scalar_on_the_left() {
        assert_eq!((s(5) + V).terms, [(ONE, s(5)), (V, s(1))]);
        assert_eq!((s(5) - V).terms, [(ONE, s(5)), (V, -s(1))]);
        assert_eq!((s(5) * V).terms, [(V, s(5))]);
        assert_eq!((s(5) * (V + L)).terms, [(V, s(5)), (L, s(5))]);
    }

    #[test]
    fn arithmetic_on_linear_combinations() {
        let a = L * 2u64 + R * 3u64;
        let b = O * 5u64 + 7u64;

        assert_eq!(
            (a.clone() + b.clone()).terms,
            [(L, s(2)), (R, s(3)), (O, s(5)), (ONE, s(7))]
        );
        assert_eq!(
            (a.clone() - b.clone()).terms,
            [(L, s(2)), (R, s(3)), (O, -s(5)), (ONE, -s(7))]
        );
        assert_eq!((a.clone() + V).terms, [(L, s(2)), (R, s(3)), (V, s(1))]);
        assert_eq!((a.clone() - V).terms, [(L, s(2)), (R, s(3)), (V, -s(1))]);
        assert_eq!(
            (a.clone() + 9u64).terms,
            [(L, s(2)), (R, s(3)), (ONE, s(9))]
        );
        assert_eq!(
            (a.clone() - 9u64).terms,
            [(L, s(2)), (R, s(3)), (ONE, -s(9))]
        );
        assert_eq!((-a.clone()).terms, [(L, -s(2)), (R, -s(3))]);
        assert_eq!((a.clone() * 4u64).terms, [(L, s(8)), (R, s(12))]);
        assert_eq!((a.clone() * s(4)).terms, [(L, s(8)), (R, s(12))]);
        assert_eq!((s(4) * a).terms, [(L, s(8)), (R, s(12))]);
    }

    #[test]
    fn terms_are_neither_merged_nor_dropped() {
        // The same variable twice, and a term that cancels.
        let lc = L + L - L;
        assert_eq!(lc.terms, [(L, s(1)), (L, s(1)), (L, -s(1))]);
        assert_eq!(eval(&lc), value_of(L));

        let zero = L * 0u64;
        assert_eq!(zero.terms, [(L, s(0))]);

        // Equality compares the lists of terms, not the values.
        assert_ne!(L + R, R + L);
        assert_eq!(eval(&(L + R)), eval(&(R + L)));
    }

    #[test]
    fn collecting_terms() {
        let terms = vec![(L, s(2)), (V, s(3)), (ONE, s(4))];

        let from_references: LinearCombination = terms.iter().collect();
        assert_eq!(from_references.terms, terms);

        let from_values: LinearCombination = terms.clone().into_iter().collect();
        assert_eq!(from_values.terms, terms);

        assert_eq!(from_values, L * 2u64 + V * 3u64 + 4u64);

        let empty: LinearCombination = Vec::<(Variable, Scalar)>::new().into_iter().collect();
        assert_eq!(empty, LinearCombination::default());
    }

    #[test]
    fn operators_agree_with_scalar_arithmetic() {
        let mut rng = thread_rng();
        let (a, b, c) = (
            Scalar::random(&mut rng),
            Scalar::random(&mut rng),
            Scalar::random(&mut rng),
        );
        let (l, r, o, v) = (value_of(L), value_of(R), value_of(O), value_of(V));

        assert_eq!(eval(&(-L)), -l);
        assert_eq!(eval(&(L + R)), l + r);
        assert_eq!(eval(&(L - R)), l - r);
        assert_eq!(eval(&(L * a)), l * a);
        assert_eq!(eval(&(a + L)), a + l);
        assert_eq!(eval(&(a - L)), a - l);
        assert_eq!(eval(&(a * L)), a * l);

        let x = L * a + R * b - c;
        let y = O - V * b + a;
        let (x_value, y_value) = (l * a + r * b - c, o - v * b + a);
        assert_eq!(eval(&x), x_value);
        assert_eq!(eval(&y), y_value);

        assert_eq!(eval(&(x.clone() + y.clone())), x_value + y_value);
        assert_eq!(eval(&(x.clone() - y.clone())), x_value - y_value);
        assert_eq!(eval(&(-x.clone())), -x_value);
        assert_eq!(eval(&(x.clone() * c)), x_value * c);
        assert_eq!(eval(&(c * x.clone())), c * x_value);
        assert_eq!(eval(&(x.clone() + c)), x_value + c);
        assert_eq!(eval(&(x.clone() - c)), x_value - c);
        assert_eq!(eval(&(x.clone() + O)), x_value + o);
        assert_eq!(eval(&(x - O)), x_value - o);
        assert_eq!(eval(&(V + y.clone())), v + y_value);
        assert_eq!(eval(&(V - y)), v - y_value);
    }
}
