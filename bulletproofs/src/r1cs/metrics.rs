/// The size of a constraint system, as its counters stand at the moment
/// of the call.
///
/// See [`ConstraintSystem::metrics`](crate::r1cs::ConstraintSystem::metrics).
#[derive(Debug, Clone)]
pub struct Metrics {
    /// Number of multiplication gates allocated so far.
    pub multipliers: usize,
    /// The sum of `phase_one_constraints` and `phase_two_constraints`.
    pub constraints: usize,
    /// Number of linear constraints added so far.
    ///
    /// Before the randomization phase these are the constraints of the
    /// first phase.  Inside it, the constraints that the callbacks add
    /// are counted here as well.
    pub phase_one_constraints: usize,
    /// Number of callbacks that wait for the randomization phase.
    ///
    /// Each callback counts as one, whatever number of constraints it
    /// is going to add.  The counter is zero once the callbacks have
    /// started to run.
    pub phase_two_constraints: usize,
}
